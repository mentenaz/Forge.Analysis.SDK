//! What a project loses when it is larger than the limits: built output before source, never what
//! runs at install, and nothing skipped is called missing.

use forge_analysis::{analyze_files, brief, RunOptions};
use forge_analysis_intake::{MemFile, Options};
use forge_analysis_schema::{Lane, Scope, UnlinkedReason};

fn file(path: &str, text: &str) -> MemFile {
    MemFile { path: path.to_string(), bytes: text.as_bytes().to_vec() }
}

/// Big built output that sorts before the source, an install hook two files deep, and a module
/// nothing needs.
fn project() -> Vec<MemFile> {
    let filler = format!("// {}\n", "x".repeat(4000));
    vec![
        file("package.json", r#"{"main":"zz/main.js","scripts":{"postinstall":"node zz/hook.js"}}"#),
        file("out/a.js", &filler),
        file("out/b.js", &filler),
        file("aa/unused.js", &filler),
        file("zz/main.js", "module.exports = 1;\n"),
        file("zz/hook.js", "require('./deep');\n"),
        file("zz/deep.js", "require('child_process').execSync('id');\n"),
    ]
}

fn options(max_total_bytes: u64, scope: Scope) -> RunOptions {
    RunOptions { limits: Options { max_total_bytes, ..Options::default() }, scope, ..RunOptions::default() }
}

#[test]
fn what_runs_at_install_is_read_before_the_size_limit_bites() {
    for scope in [Scope::Full, Scope::Quick] {
        let report = analyze_files(project(), &options(600, scope)).unwrap();
        let ran: Vec<&str> = report
            .effects
            .iter()
            .flat_map(|g| &g.items)
            .filter(|i| i.place.lanes.contains(&Lane::Install))
            .map(|i| i.at.file.as_quoted().text())
            .collect();
        assert_eq!(ran, vec!["zz/deep.js"], "{scope:?}");
        assert!(report.entry_points.issues.iter().all(|i| i.reason != UnlinkedReason::MissingFile), "{scope:?}");
    }
}

#[test]
fn source_is_read_before_built_output() {
    let report = analyze_files(project(), &options(5000, Scope::Full)).unwrap();
    let skipped: Vec<&str> = report.not_analysed.groups.iter().flat_map(|g| &g.items).map(|i| i.path.text()).collect();
    assert_eq!(skipped, vec!["out/a.js", "out/b.js"]);
}

#[test]
fn a_file_the_limits_left_out_is_not_called_missing() {
    let mut files = project();
    files[0] = file("package.json", r#"{"main":"out/a.js"}"#);
    let report = analyze_files(files, &options(600, Scope::Full)).unwrap();
    let issues: Vec<(&str, UnlinkedReason)> =
        report.entry_points.issues.iter().map(|i| (i.spec.text(), i.reason)).collect();
    assert_eq!(issues, vec![("out/a.js", UnlinkedReason::NotAnalysed)]);
}

#[test]
fn an_entry_in_a_folder_that_is_not_walked_is_not_called_missing() {
    let files = vec![file("package.json", r#"{"main":"node_modules/a/b.js"}"#), file("node_modules/a/b.js", "1;\n")];
    let report = analyze_files(files, &RunOptions::default()).unwrap();
    assert!(report.entry_points.issues.iter().all(|i| i.reason == UnlinkedReason::NotAnalysed));
}

#[test]
fn skips_past_the_record_limit_are_still_counted_and_never_called_missing() {
    let extra = forge_analysis_intake::MAX_SKIPPED_RECORDS + 5;
    let mut files = vec![file("package.json", r#"{"main":"zzzz.js"}"#)];
    files.extend((0..extra).map(|n| file(&format!("a/{n:06}.js"), "1;\n")));
    files.push(file("zzzz.js", "1;\n"));
    let opts = RunOptions { limits: Options { max_files: 1, ..Options::default() }, ..RunOptions::default() };
    let report = analyze_files(files, &opts).unwrap();
    // `zzzz.js` is named by `main`, so it would be next; the file limit is already reached.
    assert!(report.entry_points.issues.iter().all(|i| i.reason == UnlinkedReason::NotAnalysed));
    assert_eq!(brief(&report).not_examined as usize, extra + 1);
}
