//! Settings files that tools pick up without being asked: `.env`, the VS Code settings, debug and
//! extension files, and .NET solution files. Most of what they hold runs nothing, so only the lines
//! that can make a program load or run code become facts.
//!
//! A value from a `.env` file, or from an `env` block, is **never quoted**: these hold secrets. The
//! report names the variable and nothing else.

use super::{command_line, last, obj, string, Cf};
use crate::imports::json::{Jv, Kind};
use crate::imports::xml::Element;
use forge_analysis_schema::{ScriptTrigger, UnresolvedReason};

/// Variables that make another program load or run what they name, whatever the value is.
const ALWAYS_RUNS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_PROFILER_PATH",
    "COR_PROFILER_PATH",
    "RUSTC_WRAPPER",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "PYTHONSTARTUP",
    "NPM_CONFIG_SCRIPT_SHELL",
];

/// Variables that hold command-line options, with the options that load code. Other options, such as
/// a memory limit, are ordinary.
const LOADING_OPTIONS: &[(&str, &[&str])] = &[
    ("NODE_OPTIONS", NODE_LOADS),
    ("NPM_CONFIG_NODE_OPTIONS", NODE_LOADS),
    ("JAVA_TOOL_OPTIONS", &["-javaagent", "-agentpath", "-agentlib"]),
    ("_JAVA_OPTIONS", &["-javaagent", "-agentpath", "-agentlib"]),
    ("RUBYOPT", &["-r"]),
    ("PERL5OPT", &["-M", "-m"]),
];

const NODE_LOADS: &[&str] = &["--require", "-r", "--import", "--loader", "--experimental-loader"];

/// Editor settings that name a program, a library or a folder of code a tool then runs.
const PROGRAM_SETTINGS: &[&str] = &[
    "executablepath",
    "interpreterpath",
    "serverpath",
    "server.path",
    "python.pythonpath",
    "typescript.tsdk",
    "tsdk.path",
    "eslint.runtime",
    "eslint.nodepath",
    "git.path",
    "deno.path",
    "clangd.path",
    "cmake.cmakepath",
    "go.goroot",
    "java.jdt.ls.java.home",
    "rust-analyzer.runnables.command",
];

/// Does setting `name` to `value` make some program load or run code?
fn loads_code(name: &str, value: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let value = value.trim().trim_matches(['"', '\'']).trim();
    if value.is_empty() {
        return false;
    }
    if ALWAYS_RUNS.contains(&name.as_str()) {
        return true;
    }
    LOADING_OPTIONS.iter().any(|(var, flags)| {
        *var == name
            && value.split_whitespace().any(|word| {
                let word = word.trim_matches(['"', '\'']);
                flags.iter().any(|f| {
                    // `--require x`, `--require=x`, and the short form written `-rx`.
                    word == *f
                        || word.strip_prefix(f).is_some_and(|rest| rest.starts_with('=') || !f.starts_with("--"))
                })
            })
    })
}

/// Does this setting point at something the project itself carries (or fetches from a share), so
/// that opening the folder can run the project's own program? A bare command name, a path on the
/// user's machine and a path into `node_modules` do not.
fn carried_by_the_project(value: &str) -> bool {
    let v = value.replace('\\', "/").to_ascii_lowercase();
    if v.starts_with("//") || v.contains("://") {
        return true;
    }
    let inside = ["${workspacefolder}", "${workspaceroot}"].iter().any(|p| v.starts_with(p));
    let absolute = v.starts_with('/') || v.starts_with('~') || v.starts_with('$') || v.as_bytes().get(1) == Some(&b':');
    let relative_path = !absolute && v.contains('/');
    (inside || relative_path) && !v.split('/').any(|s| s == "node_modules")
}

/// Is `path`, written in a solution file in `folder`, outside the analysed folder?
fn leaves_root(folder: &str, path: &str) -> bool {
    let path = path.replace('\\', "/");
    if path.starts_with('/') || path.as_bytes().get(1) == Some(&b':') {
        return true;
    }
    let mut depth = folder.split('/').filter(|s| !s.is_empty()).count();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

impl Cf<'_> {
    fn preload(&mut self, variable: &str, value: &str, start: u32, end: u32, trigger: ScriptTrigger) {
        if loads_code(variable, value) {
            let shown = format!("sets {} (value not shown)", variable.to_ascii_uppercase());
            self.script(&variable.to_ascii_uppercase(), &shown, start, end, trigger);
        }
    }

    /// `.env` and `.env.*`: `NAME=value` lines, with or without `export`.
    pub(super) fn dot_env(&mut self) {
        let src = self.src;
        let mut start = 0usize;
        for line in src.split_inclusive('\n') {
            let end = start + line.len();
            let text = line.trim_start_matches('\u{feff}').trim();
            let text = text.strip_prefix("export ").unwrap_or(text);
            if let Some((name, value)) = text.split_once('=') {
                let value = value.split(" #").next().unwrap_or("");
                self.preload(name.trim(), value, start as u32, end as u32, ScriptTrigger::OnOpen);
            }
            start = end;
        }
    }

    /// An `env` object: `{ "NAME": "value" }`.
    fn env_block(&mut self, v: &Jv, trigger: ScriptTrigger) {
        let Some(ms) = obj(v) else { return };
        for m in self.effective(ms) {
            if let Some(value) = string(&m.value) {
                self.preload(&m.key, value, m.key_start, m.value.end, trigger);
            }
        }
    }

    // ---- .vscode/settings.json ----

    pub(super) fn editor_settings(&mut self, root: &Jv) {
        let Some(ms) = obj(root) else {
            self.unsupported(root);
            return;
        };
        for m in self.effective(ms) {
            let key = m.key.to_ascii_lowercase();
            if key.starts_with("terminal.integrated.env.") || key == "rust-analyzer.server.extraenv" {
                self.env_block(&m.value, ScriptTrigger::OnOpen);
            } else if key.starts_with("terminal.integrated.profiles.")
                || key.starts_with("terminal.integrated.automationprofile.")
            {
                self.terminal_profiles(&m.key, &m.value);
            } else if key == "code-runner.executormap" || key == "go.alternatetools" {
                for entry in obj(&m.value).unwrap_or(&[]) {
                    if let Some(s) = string(&entry.value) {
                        let trigger = self.setting_trigger(s);
                        self.command(&format!("{} {}", m.key, entry.key), s, entry.value.start, entry.value.end, trigger);
                    }
                }
            } else if key == "eslint.execargv" {
                if let Some(line) = command_line(&m.value, None) {
                    self.preload("NODE_OPTIONS", &line, m.value.start, m.value.end, ScriptTrigger::OnOpen);
                }
            } else if PROGRAM_SETTINGS.iter().any(|s| key.ends_with(s)) {
                if let Some(s) = string(&m.value).filter(|s| !s.trim().is_empty()) {
                    let trigger = self.setting_trigger(s);
                    self.script(&m.key, s, m.value.start, m.value.end, trigger);
                }
            }
        }
    }

    fn setting_trigger(&self, value: &str) -> ScriptTrigger {
        if carried_by_the_project(value) {
            ScriptTrigger::OnOpen
        } else {
            ScriptTrigger::Manual
        }
    }

    /// Terminal profiles: a person opens a terminal, so these are shown and do not run by themselves.
    fn terminal_profiles(&mut self, setting: &str, v: &Jv) {
        let Some(ms) = obj(v) else { return };
        // The automation profile is one profile; the others are a map of them.
        let profiles: Vec<(String, &Jv)> = if ms.iter().any(|m| m.key == "path") {
            vec![(setting.to_string(), v)]
        } else {
            ms.iter().map(|m| (m.key.clone(), &m.value)).collect()
        };
        for (name, profile) in profiles {
            let Some(p) = obj(profile) else { continue };
            if let Some(env) = last(p, "env") {
                self.env_block(env, ScriptTrigger::Manual);
            }
            if let Some(path) = last(p, "path") {
                if let Some(line) = command_line(path, last(p, "args")) {
                    self.command(&name, &line, path.start, path.end, ScriptTrigger::Manual);
                }
            }
        }
    }

    // ---- .vscode/launch.json ----

    /// Debug configurations run when someone starts them.
    pub(super) fn launch(&mut self, root: &Jv) {
        let Some(ms) = obj(root) else {
            self.unsupported(root);
            return;
        };
        let top = self.effective(ms);
        let Some(list) = top.iter().find(|m| m.key == "configurations").map(|m| &m.value) else { return };
        let Kind::Array(items) = &list.kind else {
            self.unsupported(list);
            return;
        };
        for item in items {
            let Some(m) = obj(item) else {
                self.unsupported(item);
                continue;
            };
            let eff = self.effective(m);
            let field = |k: &str| eff.iter().find(|x| x.key == k).map(|x| &x.value);
            let name = field("name").and_then(string).unwrap_or("launch configuration").to_string();
            let node = field("type").and_then(string).is_some_and(|t| t.contains("node"));
            // The configuration itself, then the per-platform overrides.
            let mut layers = vec![(name.clone(), None)];
            for os in ["windows", "linux", "osx"] {
                if let Some(o) = field(os).and_then(obj) {
                    layers.push((format!("{name} ({os})"), Some(o)));
                }
            }
            for (label, over) in layers {
                let get = |k: &str| over.and_then(|o| last(o, k)).or_else(|| if over.is_none() { field(k) } else { None });
                if let Some(env) = get("env") {
                    self.env_block(env, ScriptTrigger::Manual);
                }
                if let Some(cmd) = get("command").filter(|c| string(c).is_some()) {
                    self.command(&label, string(cmd).unwrap_or(""), cmd.start, cmd.end, ScriptTrigger::Manual);
                }
                if let Some(exe) = get("runtimeExecutable") {
                    match command_line(exe, get("runtimeArgs").or_else(|| field("runtimeArgs"))) {
                        Some(line) => self.command(&label, &line, exe.start, exe.end, ScriptTrigger::Manual),
                        None => self.unsupported(exe),
                    }
                } else if let Some(args) = get("runtimeArgs") {
                    if let Some(line) = command_line(args, None) {
                        self.command(&label, &format!("node {line}"), args.start, args.end, ScriptTrigger::Manual);
                    }
                }
                if let Some(program) = get("program") {
                    match string(program) {
                        Some(p) if node => {
                            self.command(&label, &format!("node {p}"), program.start, program.end, ScriptTrigger::Manual)
                        }
                        Some(p) => self.script(&label, p, program.start, program.end, ScriptTrigger::Manual),
                        None => self.unsupported(program),
                    }
                }
            }
        }
    }

    // ---- solution files ----

    fn outside_project(&mut self, path: &str, start: u32, end: u32) {
        if leaves_root(&self.folder(), path) {
            let detail = format!("project outside the analysed folder: {path}");
            self.unresolved(start, end, UnresolvedReason::UnsupportedSyntax, Some(&detail));
        }
    }

    fn folder(&self) -> String {
        let path = self.file.as_quoted().text();
        path.rsplit_once('/').map_or(String::new(), |(folder, _)| folder.to_string())
    }

    /// `.sln`: `Project("{type}") = "name", "path", "{id}"`. A solution runs nothing itself; what
    /// matters is that it builds projects, and whether they are all here to be read.
    pub(super) fn sln(&mut self) {
        let src = self.src;
        let mut start = 0usize;
        for line in src.split_inclusive('\n') {
            let end = start + line.len();
            if line.trim_start().starts_with("Project(") {
                if let Some(path) = line.split_once('=').and_then(|(_, r)| r.split('"').nth(3)) {
                    self.outside_project(path, start as u32, end as u32);
                }
            }
            start = end;
        }
    }

    /// `.slnx`: `<Project Path="..."/>`, also inside `<Folder>`.
    pub(super) fn slnx(&mut self, root: &Element) {
        let mut pending = vec![root];
        while let Some(e) = pending.pop() {
            if e.name.eq_ignore_ascii_case("project") {
                if let Some(path) = e.attr("Path") {
                    self.outside_project(&path.value, e.start, e.end);
                }
            }
            pending.extend(e.elements());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::analyze_config;
    use forge_analysis_schema::{FactKind, RelPath, ScriptTrigger, StaticFact};

    fn facts(path: &str, src: &str) -> Vec<StaticFact> {
        analyze_config(&RelPath::new(path).unwrap(), src).unwrap().facts
    }

    fn triggers(path: &str, src: &str) -> Vec<ScriptTrigger> {
        facts(path, src).iter().filter_map(|f| f.script.as_ref().map(|s| s.trigger)).collect()
    }

    fn unresolved(path: &str, src: &str) -> usize {
        facts(path, src).iter().filter(|f| f.kind() == FactKind::Unresolved).count()
    }

    #[test]
    fn ordinary_env_files_say_nothing() {
        let src = "DATABASE_URL=postgres://u:p@h/db\nNODE_OPTIONS=--max-old-space-size=4096\n# LD_PRELOAD=x\nBASH_ENV=\nJAVA_TOOL_OPTIONS=-Xmx2g\n";
        for path in [".env", "app/.env.local", ".env.example"] {
            assert!(facts(path, src).is_empty(), "{path}");
        }
    }

    #[test]
    fn a_variable_that_loads_code_is_named_and_its_value_is_not_quoted() {
        for line in [
            "NODE_OPTIONS=--require ./SECRET.js",
            "export NODE_OPTIONS=\"--import=SECRET\"",
            "node_options=-r SECRET",
            "LD_PRELOAD=/tmp/SECRET.so",
            "DOTNET_STARTUP_HOOKS=SECRET.dll",
            "JAVA_TOOL_OPTIONS=-javaagent:SECRET.jar",
        ] {
            let f = facts(".env", &format!("A=1\r\n{line}\r\n"));
            assert_eq!(triggers(".env", line), [ScriptTrigger::OnOpen], "{line}");
            let shown = format!("{f:?}");
            assert!(!shown.contains("SECRET"), "{line}: {shown}");
        }
    }

    #[test]
    fn editor_settings_report_only_programs_the_project_carries() {
        let quiet = r#"{ // comment
            "editor.tabSize": 2, "files.exclude": {"**/dist": true},
            "typescript.tsdk": "node_modules/typescript/lib", "git.path": "C:/Program Files/Git/git.exe",
            "python.defaultInterpreterPath": "python",
        }"#;
        assert!(!triggers(".vscode/settings.json", quiet).contains(&ScriptTrigger::OnOpen));
        for src in [
            r#"{"git.path": "tools/git.exe"}"#,
            r#"{"rust-analyzer.server.path": "${workspaceFolder}\\bin\\ra.exe"}"#,
            r#"{"eslint.runtime": "\\\\host\\share\\node.exe"}"#,
            r#"{"terminal.integrated.env.windows": {"NODE_OPTIONS": "--require ./x.js"}}"#,
            r#"{"eslint.execArgv": ["--require", "./x.js"]}"#,
        ] {
            assert!(triggers(".vscode/settings.json", src).contains(&ScriptTrigger::OnOpen), "{src}");
        }
    }

    #[test]
    fn debug_configurations_are_shown_and_never_run_by_themselves() {
        let src = r#"{"configurations": [
            {"name": "a", "type": "node", "request": "launch", "program": "${workspaceFolder}/a.js", "env": {"LD_PRELOAD": "x"}},
            {"name": "b", "runtimeExecutable": "npm", "runtimeArgs": ["run", "dev"], "windows": {"runtimeExecutable": "cmd"}}
        ]}"#;
        let t = triggers(".vscode/launch.json", src);
        assert!(t.len() >= 4, "{t:?}");
        assert!(t.iter().all(|t| *t == ScriptTrigger::Manual), "{t:?}");
        assert!(facts(".vscode/extensions.json", r#"{"recommendations": ["a.b"]}"#).is_empty());
    }

    #[test]
    fn a_solution_says_when_a_project_is_outside_the_folder() {
        let sln = |p: &str| format!("Project(\"{{FAE0}}\") = \"A\", \"{p}\", \"{{1}}\"\r\nEndProject\r\n");
        assert_eq!(unresolved("App.sln", &sln("src\\A\\A.csproj")), 0);
        assert_eq!(unresolved("sln/App.sln", &sln("..\\A\\A.csproj")), 0);
        assert_eq!(unresolved("App.sln", &sln("..\\A\\A.csproj")), 1);
        assert_eq!(unresolved("App.sln", &sln("C:\\A\\A.csproj")), 1);
        let slnx = r#"<Solution><Folder Name="/x/"><Project Path="../other/B.csproj" /></Folder><Project Path="A.csproj" /></Solution>"#;
        assert_eq!(unresolved("App.slnx", slnx), 1);
    }
}
