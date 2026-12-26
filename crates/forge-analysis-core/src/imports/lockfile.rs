//! `package-lock.json` and `npm-shrinkwrap.json`: the exact versions that would be installed.
//! Read with the strict JSON reader, so that each package has its place in the file.

use crate::imports::json::{self, Jv, Kind, Member};
use forge_analysis_schema::{RelPath, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locked {
    pub name: String,
    pub version: String,
    pub at: Span,
}

#[derive(Debug, Default)]
pub struct Lockfile {
    pub packages: Vec<Locked>,
    /// Entries with no registry version to compare: a git, file or URL source, or a shape we do not read.
    pub skipped: u32,
}

pub fn is_npm_lockfile(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("package-lock.json" | "npm-shrinkwrap.json"))
}

fn member<'j>(v: &'j Jv, key: &str) -> Option<&'j Jv> {
    match &v.kind {
        // The last repeat wins, as it does for npm.
        Kind::Object(ms) => ms.iter().rev().find(|m| m.key == key).map(|m| &m.value),
        _ => None,
    }
}

fn text<'j>(v: &'j Jv, key: &str) -> Option<&'j str> {
    match member(v, key).map(|v| &v.kind) {
        Some(Kind::Str(s)) => Some(s),
        _ => None,
    }
}

fn registry_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit()) && !v.contains(':') && !v.contains('/')
}

struct Reader<'a> {
    file: &'a RelPath,
    starts: Vec<u32>,
    out: Lockfile,
}

impl Reader<'_> {
    fn add(&mut self, name: &str, version: &str, m: &Member) {
        let line = |o: u32| self.starts.partition_point(|&s| s <= o) as u32;
        let at = Span {
            file: self.file.clone(),
            start_line: line(m.key_start),
            end_line: line(m.key_end.saturating_sub(1).max(m.key_start)),
            start_byte: m.key_start,
            end_byte: m.key_end,
        };
        self.out.packages.push(Locked { name: name.to_string(), version: version.to_string(), at });
    }

    /// The `packages` table of lockfile versions 2 and 3.
    fn table(&mut self, members: &[Member]) {
        for m in members {
            // The root, and folders of this repository, are the project itself.
            let Some(at) = m.key.rfind("node_modules/") else { continue };
            if matches!(member(&m.value, "link").map(|v| &v.kind), Some(Kind::Bool(true))) {
                continue;
            }
            let name = text(&m.value, "name").unwrap_or(&m.key[at + "node_modules/".len()..]);
            match text(&m.value, "version") {
                Some(v) if registry_version(v) => self.add(name, v, m),
                _ => self.out.skipped += 1,
            }
        }
    }

    /// The nested `dependencies` of lockfile version 1. Nesting is bounded by the JSON reader.
    fn tree(&mut self, members: &[Member]) {
        for m in members {
            match text(&m.value, "version") {
                Some(v) if registry_version(v) => self.add(&m.key, v, m),
                // `npm:real-name@1.2.3` installs another package under this name.
                Some(v) => match v.strip_prefix("npm:").and_then(|r| r.rsplit_once('@')) {
                    Some((name, v)) if registry_version(v) => self.add(name, v, m),
                    _ => self.out.skipped += 1,
                },
                None => self.out.skipped += 1,
            }
            if let Some(Kind::Object(inner)) = member(&m.value, "dependencies").map(|v| &v.kind) {
                self.tree(inner);
            }
        }
    }
}

/// None when the text is not a lockfile we can read.
pub fn analyze_lockfile(file: &RelPath, src: &str) -> Option<Lockfile> {
    let root = json::parse(src).ok()?;
    let starts = std::iter::once(0)
        .chain(src.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| u32::try_from(i + 1).unwrap_or(u32::MAX)))
        .collect();
    let mut r = Reader { file, starts, out: Lockfile::default() };
    match (member(&root, "packages").map(|v| &v.kind), member(&root, "dependencies").map(|v| &v.kind)) {
        (Some(Kind::Object(ms)), _) => r.table(ms),
        (None, Some(Kind::Object(ms))) => r.tree(ms),
        // A project with no dependencies has neither table.
        (None, None) if member(&root, "lockfileVersion").is_some() => {}
        _ => return None,
    }
    Some(r.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(src: &str) -> Option<(Vec<String>, u32)> {
        let l = analyze_lockfile(&RelPath::new("package-lock.json").unwrap(), src)?;
        Some((l.packages.iter().map(|p| format!("{}@{}", p.name, p.version)).collect(), l.skipped))
    }

    #[test]
    fn both_shapes_are_read_and_the_rest_is_counted() {
        let v3 = r#"{"lockfileVersion":3,"packages":{"":{"name":"me","version":"1.0.0"},
            "node_modules/a":{"version":"1.0.0"},
            "node_modules/a/node_modules/@s/b":{"version":"2.0.0-rc.1"},
            "node_modules/alias":{"name":"real","version":"3.0.0"},
            "node_modules/w":{"link":true},"packages/w":{"version":"1.0.0"},
            "node_modules/g":{"version":"git+https://x.test/g.git"}}}"#;
        let (found, skipped) = read(v3).unwrap();
        assert_eq!(found, ["a@1.0.0", "@s/b@2.0.0-rc.1", "real@3.0.0"]);
        assert_eq!(skipped, 1);
        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"npm:c@2.0.0"}}},
            "f":{"version":"file:../f"}}}"#;
        assert_eq!(read(v1).unwrap(), (vec!["a@1.0.0".to_string(), "c@2.0.0".to_string()], 1));
        assert_eq!(read(r#"{"lockfileVersion":3}"#).unwrap().0.len(), 0);
        assert!(read("{}").is_none());
        assert!(read("not json").is_none());
    }
}
