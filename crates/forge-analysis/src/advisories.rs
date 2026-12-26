//! Lockfile versions compared with advisory data the caller supplies. The library reads no file
//! and makes no connection: `forge-analysis-advisories` reads the OSV download.

use forge_analysis_core::imports::{analyze_lockfile, is_npm_lockfile};
use forge_analysis_intake::Snapshot;
use forge_analysis_report::AdvisoryCheck;
use forge_analysis_schema::{AdvisoryInfo, FactKind, Quoted, Span, StaticFact};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdvisoryHit {
    pub name: String,
    pub version: String,
    pub id: String,
    pub malicious: bool,
}

#[derive(Debug, Default)]
pub struct AdvisoryLookup {
    pub hits: Vec<AdvisoryHit>,
    /// The newest change in the data, `YYYY-MM-DD`.
    pub data_date: Option<String>,
    pub records_unreadable: u32,
}

pub trait AdvisorySource: std::fmt::Debug + Send + Sync {
    /// The advisories that cover any of these (name, version) pairs.
    fn lookup(&self, packages: &BTreeSet<(String, String)>) -> Result<AdvisoryLookup, String>;
}

#[derive(Debug, Default)]
pub(crate) struct Checked {
    pub(crate) check: AdvisoryCheck,
    pub(crate) facts: Vec<StaticFact>,
}

/// Lockfiles of kinds we do not read. They are named, so that a check is not taken to cover them.
fn other_lockfile(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb" | "packages.lock.json" | "Cargo.lock"
            | "poetry.lock" | "uv.lock" | "Pipfile.lock" | "composer.lock" | "Gemfile.lock" | "go.sum")
    )
}

pub(crate) fn check_advisories(snap: &Snapshot, source: Option<&dyn AdvisorySource>) -> Result<Checked, String> {
    let Some(source) = source else { return Ok(Checked::default()) };
    let mut check = AdvisoryCheck { checked: true, ..AdvisoryCheck::default() };
    let mut places: BTreeMap<(String, String), Vec<Span>> = BTreeMap::new();
    let mut read: BTreeSet<&str> = BTreeSet::new();
    for f in snap.files() {
        let name = f.path.as_quoted().text();
        if !is_npm_lockfile(name) {
            continue;
        }
        match f.text.as_ref().and_then(|t| analyze_lockfile(&f.path, t)) {
            Some(lock) => {
                read.insert(name);
                check.lockfiles.push(f.path.as_quoted().clone());
                check.entries_skipped = check.entries_skipped.saturating_add(lock.skipped);
                for p in lock.packages {
                    places.entry((p.name, p.version)).or_default().push(p.at);
                }
            }
            None => check.not_checked.push(f.path.as_quoted().clone()),
        }
    }
    let all = snap
        .files()
        .iter()
        .map(|f| f.path.as_quoted().text())
        .chain(snap.unread().iter().map(String::as_str));
    let mut missed: BTreeSet<&str> = all.filter(|n| other_lockfile(n)).collect();
    // A lockfile the limits left out is not in the files that were read.
    missed.extend(snap.unread().iter().map(String::as_str).filter(|n| is_npm_lockfile(n) && !read.contains(n)));
    check.not_checked.extend(missed.into_iter().map(Quoted::new));

    check.packages = u32::try_from(places.len()).unwrap_or(u32::MAX);
    let wanted: BTreeSet<(String, String)> = places.keys().cloned().collect();
    let mut found = source.lookup(&wanted)?;
    found.hits.sort();
    found.hits.dedup();
    check.data_date = found.data_date.as_deref().map(Quoted::new);
    check.records_unreadable = found.records_unreadable;
    // One entry for each package version, however many advisories cover it.
    let mut listed: BTreeMap<(String, String), (Vec<String>, bool)> = BTreeMap::new();
    for hit in found.hits {
        let entry = listed.entry((hit.name, hit.version)).or_default();
        if entry.0.last() != Some(&hit.id) {
            entry.0.push(hit.id);
        }
        entry.1 |= hit.malicious;
    }
    let mut facts = Vec::new();
    for (key, (ids, malicious)) in listed {
        for at in places.get(&key).into_iter().flatten() {
            let detail = format!("{}@{}", key.0, key.1);
            let mut fact = StaticFact::new(FactKind::Advisory, at.clone(), Some(Quoted::new(&detail)));
            fact.advisory = Some(AdvisoryInfo {
                name: Quoted::new(&key.0),
                version: Quoted::new(&key.1),
                ids: ids.iter().map(|id| Quoted::new(id)).collect(),
                malicious,
            });
            facts.push(fact);
        }
    }
    Ok(Checked { check, facts })
}
