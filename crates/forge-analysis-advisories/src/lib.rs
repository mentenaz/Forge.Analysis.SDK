//! Reads the OSV npm download (`npm/all.zip`, one JSON record per advisory) from a local file.
//! No connection is made. The file is outside data: sizes are bounded, nothing is unpacked to disk,
//! and a record that cannot be read is counted.

use forge_analysis::{AdvisoryHit, AdvisoryLookup, AdvisorySource};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};
use std::path::PathBuf;

const MAX_RECORDS: usize = 2_000_000;
const MAX_RECORD_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ID_BYTES: usize = 100;

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    modified: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: serde_json::Value,
}

#[derive(Deserialize)]
struct Affected {
    #[serde(default)]
    package: Option<Package>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    database_specific: serde_json::Value,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

/// CWE-506 is "embedded malicious code".
fn says_malware(v: &serde_json::Value) -> bool {
    v.get("cwe_ids").and_then(|c| c.as_array()).is_some_and(|c| c.iter().any(|x| x == "CWE-506"))
        || v.get("cwes")
            .and_then(|c| c.as_array())
            .is_some_and(|c| c.iter().any(|x| x.get("cweId").is_some_and(|i| i == "CWE-506")))
}

fn in_range(version: &semver::Version, range: &Range) -> bool {
    if range.kind != "SEMVER" && range.kind != "ECOSYSTEM" {
        return false;
    }
    let mut events: Vec<(semver::Version, &str)> = range
        .events
        .iter()
        .flat_map(|e| e.iter())
        .filter_map(|(kind, v)| {
            let v = if v == "0" { Some(semver::Version::new(0, 0, 0)) } else { semver::Version::parse(v).ok() };
            // "0" means from the beginning, which includes pre-releases of 0.0.0.
            v.map(|v| (v, kind.as_str()))
        })
        .collect();
    events.sort_by(|a, b| a.0.cmp_precedence(&b.0));
    let from_start = range.events.iter().any(|e| e.get("introduced").is_some_and(|v| v == "0"));
    let mut inside = from_start;
    for (at, kind) in &events {
        let order = version.cmp_precedence(at);
        match kind {
            &"introduced" if order.is_ge() => inside = true,
            &"fixed" | &"limit" if order.is_ge() => inside = false,
            &"last_affected" if order.is_gt() => inside = false,
            _ => {}
        }
    }
    inside
}

fn covers(a: &Affected, version: &str) -> bool {
    a.versions.iter().any(|v| v == version)
        || semver::Version::parse(version).is_ok_and(|v| a.ranges.iter().any(|r| in_range(&v, r)))
}

fn date(text: &str) -> Option<&str> {
    let d = text.get(..10)?;
    d.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() }).then_some(d)
}

/// Looks the packages up in an OSV zip that is already open.
pub fn lookup_in<R: Read + Seek>(reader: R, packages: &BTreeSet<(String, String)>) -> Result<AdvisoryLookup, String> {
    let mut zip = zip::ZipArchive::new(reader).map_err(|e| format!("not a readable zip: {e}"))?;
    if zip.len() > MAX_RECORDS {
        return Err("more records than any advisory download has".to_string());
    }
    let mut wanted: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, version) in packages {
        wanted.entry(name).or_default().push(version);
    }
    let mut out = AdvisoryLookup::default();
    let mut records = 0u64;
    let mut newest = String::new();
    let mut text = Vec::new();
    for i in 0..zip.len() {
        let mut skip = || out.records_unreadable = out.records_unreadable.saturating_add(1);
        let Ok(entry) = zip.by_index(i) else {
            skip();
            continue;
        };
        if !entry.name().ends_with(".json") {
            continue;
        }
        text.clear();
        if entry.take(MAX_RECORD_BYTES + 1).read_to_end(&mut text).is_err() || text.len() as u64 > MAX_RECORD_BYTES {
            skip();
            continue;
        }
        let Ok(record) = serde_json::from_slice::<Record>(&text) else {
            skip();
            continue;
        };
        records += 1;
        if let Some(d) = date(&record.modified) {
            if d > newest.as_str() {
                newest = d.to_string();
            }
        }
        if record.withdrawn.is_some() || record.id.len() > MAX_ID_BYTES {
            continue;
        }
        for a in &record.affected {
            let Some(p) = a.package.as_ref().filter(|p| p.ecosystem == "npm") else { continue };
            let Some(versions) = wanted.get(p.name.as_str()) else { continue };
            let malicious = record.id.starts_with("MAL-")
                || record.aliases.iter().any(|x| x.starts_with("MAL-"))
                || says_malware(&record.database_specific)
                || says_malware(&a.database_specific);
            for v in versions.iter().filter(|v| covers(a, v)) {
                out.hits.push(AdvisoryHit { name: p.name.clone(), version: v.to_string(), id: record.id.clone(), malicious });
            }
        }
    }
    // An empty or wrong zip must not read as "checked, nothing found".
    if records == 0 {
        return Err("no advisory records in the file".to_string());
    }
    out.data_date = (!newest.is_empty()).then_some(newest);
    Ok(out)
}

/// The OSV download on disk.
#[derive(Debug)]
pub struct OsvZip(pub PathBuf);

impl AdvisorySource for OsvZip {
    fn lookup(&self, packages: &BTreeSet<(String, String)>) -> Result<AdvisoryLookup, String> {
        let file = std::fs::File::open(&self.0).map_err(|e| format!("cannot open the file: {e}"))?;
        lookup_in(std::io::BufReader::new(file), packages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_analysis::{analyze_files, brief, MemFile, RunOptions, Verdict};
    use std::io::{Cursor, Write};
    use std::sync::Arc;

    fn zip_of(records: &[&str]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (i, r) in records.iter().enumerate() {
            w.start_file(format!("r{i}.json"), zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(r.as_bytes()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    const BAD: &str = r#"{"id":"MAL-1","modified":"2026-03-04T00:00:00Z","affected":[
        {"package":{"ecosystem":"npm","name":"evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}"#;
    const VULN: &str = r#"{"id":"GHSA-x","modified":"2026-05-06T00:00:00Z","affected":[
        {"package":{"ecosystem":"npm","name":"old"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"last_affected":"2.0.3"}]}]},
        {"package":{"ecosystem":"PyPI","name":"evil"},"versions":["1.0.0"]}]}"#;
    const GONE: &str = r#"{"id":"MAL-2","modified":"2026-01-01T00:00:00Z","withdrawn":"2026-01-02T00:00:00Z","affected":[
        {"package":{"ecosystem":"npm","name":"fine"},"versions":["1.0.0"]}]}"#;

    fn hits(packages: &[(&str, &str)]) -> Vec<String> {
        let wanted = packages.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
        let found = lookup_in(Cursor::new(zip_of(&[BAD, VULN, GONE, "not json"])), &wanted).unwrap();
        assert_eq!(found.data_date.as_deref(), Some("2026-05-06"));
        assert_eq!(found.records_unreadable, 1);
        found.hits.iter().map(|h| format!("{}@{} {} {}", h.name, h.version, h.id, h.malicious)).collect()
    }

    #[test]
    fn versions_are_matched_by_list_and_range() {
        let found = hits(&[
            ("evil", "9.9.9"), ("fine", "1.0.0"), ("old", "0.9.0"), ("old", "1.0.0"), ("old", "1.2.0"),
            ("old", "2.0.3"), ("old", "2.0.4"), ("old", "1.2.0-rc.1"),
        ]);
        let expected = ["evil@9.9.9 MAL-1 true", "old@1.0.0 GHSA-x false", "old@1.2.0-rc.1 GHSA-x false", "old@2.0.3 GHSA-x false"];
        let found: BTreeSet<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(found, expected.into_iter().collect());
    }

    #[test]
    fn a_wrong_file_is_an_error_not_a_clean_result() {
        let none = BTreeSet::new();
        assert!(lookup_in(Cursor::new(b"nonsense".to_vec()), &none).is_err());
        assert!(lookup_in(Cursor::new(zip_of(&[])), &none).is_err());
        assert!(lookup_in(Cursor::new(zip_of(&["{}"])), &none).is_err());
    }

    #[test]
    fn a_package_version_is_counted_once_with_all_its_advisories_and_places() {
        let second = VULN.replace("GHSA-x", "GHSA-y");
        let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/old":{"version":"1.0.0"},
            "node_modules/a/node_modules/old":{"version":"1.0.0"}}}"#;
        let files = ["package-lock.json", "web/package-lock.json"]
            .map(|path| MemFile { path: path.into(), bytes: lock.as_bytes().to_vec() });
        let source = Arc::new(Mem(zip_of(&[VULN, &second]))) as Arc<dyn AdvisorySource>;
        let report = analyze_files(files.into(), &RunOptions { advisories: Some(source), ..RunOptions::default() }).unwrap();
        assert_eq!(report.advisories.items.len(), 1);
        let item = &report.advisories.items[0];
        assert_eq!((item.info.ids.len(), item.places.len()), (2, 4));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].support.len(), 4);
    }

    /// Serves a zip held in memory.
    #[derive(Debug)]
    struct Mem(Vec<u8>);
    impl AdvisorySource for Mem {
        fn lookup(&self, p: &BTreeSet<(String, String)>) -> Result<AdvisoryLookup, String> {
            lookup_in(Cursor::new(self.0.clone()), p)
        }
    }

    #[test]
    fn only_a_malicious_package_asks_for_a_review_and_an_unchecked_run_says_so() {
        let run = |package: &str, check: bool| {
            let lock = format!(r#"{{"lockfileVersion":3,"packages":{{"node_modules/{package}":{{"version":"1.0.0"}}}}}}"#);
            let files = vec![
                MemFile { path: "a.js".into(), bytes: b"export const a = 1;".to_vec() },
                MemFile { path: "package-lock.json".into(), bytes: lock.into_bytes() },
                MemFile { path: "yarn.lock".into(), bytes: b"x".to_vec() },
            ];
            let advisories = check.then(|| Arc::new(Mem(zip_of(&[BAD, VULN]))) as Arc<dyn AdvisorySource>);
            brief(&analyze_files(files, &RunOptions { advisories, ..RunOptions::default() }).unwrap())
        };
        let bad = run("evil", true);
        assert_eq!(bad.verdict, Verdict::Review);
        assert!(bad.advisories.checked);
        assert_eq!((bad.advisories.packages, bad.advisories.not_checked), (1, 1));
        let vulnerable = run("old", true);
        assert_eq!(vulnerable.verdict, Verdict::NothingFound);
        assert_eq!(vulnerable.findings.len(), 1);
        let unchecked = run("evil", false);
        assert_eq!(unchecked.verdict, Verdict::NothingFound);
        assert!(!unchecked.advisories.checked);
        assert!(unchecked.findings.is_empty());
    }
}
