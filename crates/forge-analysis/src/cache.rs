//! Compressed files that a build tool writes into its own cache. They are not opened, like any
//! archive, but they do not decide the brief's verdict. The list is narrow on purpose, and each entry
//! asks for the project file that would make that tool write there. A project can still fake both.

use forge_analysis_core::imports::analyze_package;
use forge_analysis_intake::SnapshotFile;
use forge_analysis_schema::FactKind;
use std::collections::BTreeSet;

/// The folders (`""` for the root, otherwise ending in `/`) that hold each tool's project file.
pub(crate) struct CacheOwners {
    next: BTreeSet<String>,
    dotnet: BTreeSet<String>,
}

fn folder(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..=i])
}

impl CacheOwners {
    pub(crate) fn find(files: &[SnapshotFile]) -> Self {
        let mut next = BTreeSet::new();
        let mut dotnet = BTreeSet::new();
        for f in files {
            let name = f.path.as_quoted().text();
            let base = &name[folder(name).len()..];
            if base.ends_with(".csproj") {
                dotnet.insert(folder(name).to_string());
            } else if base == "package.json" {
                let uses_next = f.text.as_ref().and_then(|t| analyze_package(&f.path, t, false)).is_some_and(|p| {
                    p.facts
                        .iter()
                        .any(|x| x.kind() == FactKind::Dependency && x.detail().is_some_and(|d| d.text() == "next"))
                });
                if uses_next {
                    next.insert(folder(name).to_string());
                }
            }
        }
        CacheOwners { next, dotnet }
    }

    /// `.next/cache/**.pack.gz` or `.next/dev/cache/**.pack.gz` beside a `package.json` that uses
    /// Next, and `obj/**/compressed/*.gz` beside a `.csproj`.
    pub(crate) fn is_build_cache(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        let Some((file, dirs)) = parts.split_last() else { return false };
        let owner = |i: usize| dirs[..i].iter().map(|d| format!("{d}/")).collect::<String>();
        (0..dirs.len()).any(|i| match dirs[i] {
            ".next" => {
                let cache = matches!(&dirs[i + 1..], ["cache", ..] | ["dev", "cache", ..]);
                cache && file.ends_with(".pack.gz") && self.next.contains(&owner(i))
            }
            "obj" => {
                i + 1 < dirs.len()
                    && dirs.last() == Some(&"compressed")
                    && file.ends_with(".gz")
                    && self.dotnet.contains(&owner(i))
            }
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analyze_files, brief, RunOptions, Verdict};
    use forge_analysis_intake::MemFile;
    use forge_analysis_report::NotAnalysedKind;

    fn owners() -> CacheOwners {
        let set = |d: &[&str]| d.iter().map(|s| s.to_string()).collect();
        CacheOwners { next: set(&["", "web/"]), dotnet: set(&["Api/"]) }
    }

    #[test]
    fn only_the_listed_places_beside_their_project_file_count() {
        let o = owners();
        for p in [
            ".next/cache/webpack/client/0.pack.gz",
            "web/.next/dev/cache/webpack/server/index.pack.gz",
            "Api/obj/Debug/net10.0/compressed/a.gz",
        ] {
            assert!(o.is_build_cache(p), "{p}");
        }
        for p in [
            "other/.next/cache/webpack/0.pack.gz",
            ".next/static/0.pack.gz",
            ".next/cache/webpack/payload.gz",
            ".next/cache/webpack/payload.zip",
            "cache/0.pack.gz",
            "Other/obj/Debug/compressed/a.gz",
            "Api/obj/Debug/a.gz",
            "Api/obj/Debug/compressed/a.tgz.zip",
            "Api/compressed/a.gz",
        ] {
            assert!(!o.is_build_cache(p), "{p}");
        }
    }

    #[test]
    fn a_build_cache_file_is_listed_and_leaves_the_verdict_alone() {
        let run = |package: &str| {
            let file = |path: &str, text: &str| MemFile { path: path.into(), bytes: text.as_bytes().to_vec() };
            let files = vec![
                file("package.json", package),
                file("a.js", "export const a = 1;"),
                file(".next/cache/webpack/0.pack.gz", "x"),
            ];
            let report = analyze_files(files, &RunOptions::default()).unwrap();
            let kinds: Vec<_> = report.not_analysed.groups.iter().map(|g| g.kind).collect();
            (brief(&report).verdict, kinds)
        };
        let (verdict, kinds) = run(r#"{"dependencies":{"next":"15.0.0"}}"#);
        assert_eq!(verdict, Verdict::NothingFound);
        assert!(kinds.contains(&NotAnalysedKind::BuildCache), "{kinds:?}");
        // Without Next beside it, it is an ordinary archive.
        let (verdict, kinds) = run("{}");
        assert_eq!(verdict, Verdict::Incomplete);
        assert!(kinds.contains(&NotAnalysedKind::Archive), "{kinds:?}");
    }
}
