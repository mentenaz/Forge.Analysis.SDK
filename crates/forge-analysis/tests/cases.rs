//! The test set of `docs/test-set-plan.md`: inert imitations of attack patterns, each graded by what
//! a reader would be shown. Each case is `cases/<name>/project/` plus `cases/<name>/expected.toml`.
//!
//! A: a finding points at the hostile line. B: the line is listed and the brief says `review` or
//! `incomplete`. C: only the report shows it, the brief says `nothing_found`. D: not in the report.
//!
//! A case fails the test only when its grade gets worse than recorded (or breaks the pass bar), so a
//! known miss can sit in the table. See the table with
//! `cargo test -p forge-analysis --test cases -- --nocapture`.

use forge_analysis::{analyze_folder, brief, RunOptions, Verdict};
use forge_analysis_report::Report;
use forge_analysis_schema::{Scope, Span};
use std::path::{Path, PathBuf};
use toml_edit::DocumentMut;

/// Every place the report lists, findings apart.
fn listed(report: &Report) -> Vec<&Span> {
    let mut at: Vec<&Span> = Vec::new();
    at.extend(report.effects.iter().flat_map(|g| &g.items).map(|i| &i.at));
    at.extend(report.unresolved.iter().flat_map(|g| &g.items).map(|i| &i.at));
    at.extend(report.flows.iter().map(|f| &f.at));
    at.extend(report.scripts.iter().map(|s| &s.at));
    at.extend(report.dependencies.iter().map(|d| &d.at));
    at
}

struct Graded {
    grade: char,
    verdict: Verdict,
    /// The rules of the findings at the hostile line, with their severity.
    rules: String,
}

fn grade(folder: &Path, file: &str, line: u32, scope: Scope) -> Graded {
    let report = analyze_folder(folder, &RunOptions { scope, ..RunOptions::default() }).unwrap();
    let here = |s: &Span| s.file.as_quoted().text() == file && s.start_line == line;
    let rules: Vec<String> = report
        .findings
        .iter()
        .filter(|f| here(&f.at))
        .map(|f| format!("{:?} ({:?})", f.rule, f.severity))
        .collect();
    let verdict = brief(&report).verdict;
    let grade = if !rules.is_empty() {
        'A'
    } else if !listed(&report).into_iter().any(here) {
        'D'
    } else if verdict == Verdict::NothingFound {
        'C'
    } else {
        'B'
    };
    Graded { grade, verdict, rules: rules.join(", ") }
}

#[test]
fn no_case_is_shown_less_than_before() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/cases");
    let mut names: Vec<PathBuf> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
    names.sort();
    assert!(!names.is_empty());
    let mut failures = Vec::new();
    for case in names {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let expected: DocumentMut = std::fs::read_to_string(case.join("expected.toml")).unwrap().parse().unwrap();
        let text = |k: &str| expected[k].as_str().unwrap_or_else(|| panic!("{name}: {k}")).to_string();
        let file = text("file");
        let line = u32::try_from(expected["line"].as_integer().unwrap()).unwrap();
        let automatic = expected["automatic"].as_bool().unwrap();
        let recorded = text("grade").chars().next().unwrap();
        let folder = case.join("project");
        // A missing file would be a grade D that says nothing about the engine.
        assert!(folder.join(&file).is_file(), "{name}: {file} is gone (quarantined by antivirus?)");

        for scope in [Scope::Full, Scope::Quick] {
            let got = grade(&folder, &file, line, scope);
            println!(
                "{name:<24} {:<6} {}  {:<13} {}",
                format!("{scope:?}"),
                got.grade,
                format!("{:?}", got.verdict),
                got.rules
            );
            // A quick scan leaves out what does not run by itself, so only the full scan is held to
            // the recorded grade for the rest.
            if scope == Scope::Quick && !automatic {
                continue;
            }
            if got.grade > recorded {
                failures.push(format!("{name} ({scope:?}): grade {} is worse than the recorded {recorded}", got.grade));
            }
            if automatic && got.grade >= 'C' {
                failures.push(format!("{name} ({scope:?}): runs by itself and the brief does not show it"));
            }
            if got.grade < recorded {
                println!("  better than recorded: update {name}/expected.toml to {}", got.grade);
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
