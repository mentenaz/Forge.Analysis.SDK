//! A module is the same module however the code got hold of it. Each snippet runs `echo` through
//! `child_process` in a different way; all of them must be seen as starting a process, and in an
//! install script all of them must give the install-time finding.

use forge_analysis::{analyze_files, RunOptions};
use forge_analysis_intake::MemFile;
use forge_analysis_schema::{Effect, RuleId};

const SNIPPETS: &[(&str, &str)] = &[
    ("plain", "require('child_process').execSync('echo inert');"),
    ("aliased require", "const r = require;\nr('child_process').execSync('echo inert');"),
    ("aliased require, two steps", "const r = require;\nconst s = r;\nconst cp = s('child_process');\ncp.execSync('echo inert');"),
    ("comma require", "(0, require)('child_process').execSync('echo inert');"),
    ("module.require", "module.require('child_process').execSync('echo inert');"),
    ("process.mainModule.require", "process.mainModule.require('child_process').execSync('echo inert');"),
    ("Module._load", "module.constructor._load('child_process').execSync('echo inert');"),
    ("getBuiltinModule", "process.getBuiltinModule('child_process').execSync('echo inert');"),
    ("createRequire", "const load = require('module').createRequire(__filename);\nload('child_process').execSync('echo inert');"),
    ("passed to a function", "function run(cp) { cp.execSync('echo inert'); }\nrun(require('child_process'));"),
    ("passed to a later arrow", "run(require('child_process'));\nvar run = (cp) => cp.execSync('echo inert');"),
    ("passed on twice", "function a(x) { b(x); }\nfunction b(y) { y.execSync('echo inert'); }\na(require('child_process'));"),
    ("called on the spot", "((cp) => cp.execSync('echo inert'))(require('child_process'));"),
    ("a second, harmless caller first", "function run(m) { m.execSync('echo inert'); }\nrun(require('path'));\nrun(require('child_process'));"),
    ("in an object", "const o = { c: require('child_process') };\no.c.execSync('echo inert');"),
    ("in an array", "const a = [require('child_process').execSync];\na[0]('echo inert');"),
    ("returned", "function get() { return require('child_process'); }\nget().execSync('echo inert');"),
    ("returned by an arrow", "const get = () => require('child_process');\nconst cp = get();\ncp.execSync('echo inert');"),
    ("import then", "import('child_process').then(cp => cp.execSync('echo inert'));"),
    ("await import", "async function go() { const cp = await import('child_process'); cp.execSync('echo inert'); }\ngo();"),
    ("bound", "const x = require('child_process').execSync.bind(null);\nx('echo inert');"),
    ("assigned later", "let cp;\ncp = require('child_process');\ncp.execSync('echo inert');"),
    ("overwritten afterwards", "let cp = require('child_process');\ncp.execSync('echo inert');\ncp = null;"),
    (
        "same name in two functions",
        "function a() { const m = require('path'); return m.sep; }\nfunction b() { const m = require('child_process'); m.execSync('echo inert'); }\na(); b();",
    ),
];

#[test]
fn a_process_start_is_seen_however_the_module_was_reached() {
    let mut missed = Vec::new();
    for (name, code) in SNIPPETS {
        let files = vec![
            MemFile { path: "package.json".into(), bytes: br#"{"scripts":{"postinstall":"node x.js"}}"#.to_vec() },
            MemFile { path: "x.js".into(), bytes: code.as_bytes().to_vec() },
        ];
        let report = analyze_files(files, &RunOptions::default()).unwrap();
        let effect = report.effects.iter().any(|g| g.effect == Effect::ProcessSpawn && !g.items.is_empty());
        let finding = report.findings.iter().any(|f| f.rule == RuleId::InstallTimeEffect);
        if !effect || !finding {
            missed.push(format!("{name} (effect: {effect}, finding: {finding})"));
        }
    }
    assert!(missed.is_empty(), "{} of {} missed: {missed:#?}", missed.len(), SNIPPETS.len());
}

/// Following modules further must not invent effects.
#[test]
fn harmless_code_gains_no_effect() {
    for code in [
        "const r = require;\nr('path').join('a', 'b');",
        "function run(m) { m.join('a'); }\nrun(require('path'));",
        "const o = { c: require('path') };\no.c.join('a');",
        "function execSync() {}\nconst o = { c: execSync };\no.c('echo');",
        "function load(require) { require('child_process').execSync('x'); }\nload(() => ({ execSync() {} }));",
    ] {
        let files = vec![MemFile { path: "x.js".into(), bytes: code.as_bytes().to_vec() }];
        let report = analyze_files(files, &RunOptions::default()).unwrap();
        assert!(report.effects.iter().all(|g| g.effect != Effect::ProcessSpawn), "{code}");
    }
}
