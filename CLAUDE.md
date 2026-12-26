# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# Forge analysis engine

A static-only code analyser written in Rust. It reads a project and reports what the code does from
start to exit, as facts. It never runs the code it analyses. Milestone 1 covers JavaScript and
TypeScript. The engine only flags and reports: Forge is not accountable for what the analysed code
does, and the engine is not a gate for any other part of Forge.

Owner: Francois (Mentenaz). Workspace on his machine: `E:\mentenaz\forge-analysis`.
Design document: "Forge Analysis Engine: Schema Draft" (claude.ai artifact 3f5a92ba-3e69-4c4a-b58a-50ddd80b2d33).
It still lacks steps 9 to 20 and a "Legal and notices" section.

## Standing rules (never break these)

- **Static only.** Nothing in the engine executes, evaluates or imports the target code. Intake is
  read-only and never follows symlinks or junctions.
- **Nothing is skipped silently.** Every item is a fact, an unresolved fact with a reason, or a line
  in the coverage counts. People will try to find loopholes, so anything we cannot trace must still
  be counted and listed.
- **Three layers:** facts, evidence, findings. Findings: first slice built (see below). Evidence (from runs) is not built.
- **`Quoted` is the only home for target text.** Anything copied from the analysed code is a
  `Quoted`. Everything Forge writes itself is a closed enum or a `&'static str`.
- **The schema is Serialize-only.** Nothing deserializes a forged `Quoted`.
- **Completeness:** a report is `Incomplete` if any coverage count is above zero.
- **No "safe" verdicts.** The brief says `nothing_found`, `review` or `incomplete`, never "safe".
- **`unsafe_code = "forbid"`** for the whole workspace. oxc crates are pinned with `=0.159.0`.

## Crates (`crates/`)

| Crate | Role |
|---|---|
| `forge-analysis-schema` | Facts, `Quoted`, `RelPath`, `FactId`, validation. Serialize-only. |
| `forge-analysis-catalog` | What known modules, calls and members do (Node defaults). |
| `forge-analysis-intake` | Folder or in-memory files in, hashed read-only snapshot out. Size, count and depth limits, skip reasons. `snapshot` for a folder, `snapshot_from_memory` for `MemFile`s. |
| `forge-analysis-core` | The analysis: parsing with oxc, `imports/` (visitor, call graph, flow, linker, package.json). Pure: no process, network or file access. |
| `forge-analysis-report` | Builds the 12-section report model, then JSON and Markdown. Never drops an item: long sections are grouped. |
| `forge-analysis-advisories` | Reads OSV's npm download from a local zip and matches locked versions. No network. |
| `forge-analysis-research` | The findings layer: fixed rules over a built report. Pure. `findings(&Report)`. |
| `forge-analysis` | **The library.** `analyze_folder`, `analyze_files`, `analyze_snapshot`, `RunOptions` (limits, time budget, cancel flag), `brief`. Owns `REPORT_SCHEMA`. |
| `forge-analysis-cli` | Command line over the library (`--quick`, `--brief`, `--out`). `analyze_folder` is a thin wrapper kept for the tests. |

Planned and not built: a fetch crate (registry downloads).

## How a run works

intake (snapshot, hash) → per file: `analyze_package` for `package.json`, `analyze_file_full` for code →
`link_project` (follows imports across files) → `build` (report) → `findings` (research crate, put in with
`Report::set_findings`) → optional `brief`.
The time budget and cancel flag are checked between files only. One huge file is bounded by the size
limits, not by the flag. Files not reached are reported as `NotAnalysedKind::Stopped`.

## Analysis facts worth knowing

- **Where a module travels** (`imports/reach.rs`): followed within one file through a `require` alias, `createRequire`,
  `module.require` and the like, parameters, returns, object keys and array items, `await import()`/`.then`, `.bind` and later
  assignment. It means "may hold", with no ordering; a name that can hold two modules keeps the one that can do more. A
  reassigned name records its effect **and** `ambiguous_binding`. Not followed: across files (`module.exports = require(..)`),
  assignment to a property (`o.c = require(..)`), class fields, `process.binding`. Cases: `crates/forge-analysis/tests/modules.rs`.
- **Environment reads** (`imports/env.rs`): `process.env` through any name for `process` or `env`. The detail is the
  variable name, nothing for the whole environment, `[key]` for a computed one. Writing or deleting a variable is not
  recorded. Before 24 Dec 2026 none were recorded, although the catalog listed `process.env`.
- **Reading order** (`ReadOrder` in intake, `named_by` in `run.rs`): the size and count limits make order matter. Read first:
  `package.json`, files that run by themselves, and everything install hooks load (followed). Then declared entry points, then
  source, then built output (`out`, `dist`, `coverage`, `.next`, `.nuxt`; **not** `build`, which is often source), then the rest.
  Skipped paths are all kept (`Snapshot::unread`), so a file the limits left out is `not_analysed`, never a missing file.
  Before this, `Forge.Lite`'s `out/` used up the budget and neither install script was read.
- **Findings** (decided by Francois, 24 Dec 2026: designed for the Restricted Mode dialog first, both grades kept). Types in the
  schema (`findings.rs`: closed `RuleId`, grades and titles fixed per rule); rules in `forge-analysis-research`. A finding always
  cites facts. Titles say what code *can* do; an empty list is never "safe". Test files are marked (`in_test`), never graded lower.
  Untraced calls are counts, not findings. The brief carries one counted entry per rule (no target text) and (decided by Francois,
  24 Dec 2026) its verdict is `review` for any **medium or high** finding; **low** ones are shown and counted and do not
  change it (`runs_command_in_use`, `deletes_files_in_use`: effects off the install path, hundreds of places in a large
  project). Network sends alone get no finding. The design document puts the rules before the report; they read the built report instead, which
  already has flows, scripts, lanes and dependencies.
  Later: advisory matching (OSV).
- **Flows** (`flow.rs`): sources are network calls (fetch, https.get, XHR, WebSocket). Sinks are code arguments (eval, Function,
  vm, exec/spawn, worker, timer string) and callee sinks (`FlowSink::Callee`). Propagation follows oxc symbols. Each tainted value
  has a kind (`Kind`): `Data` (carries network data: strings, parsed JSON, objects built from it, the result of a helper), `Maker`
  (a function that hands back a handle), `Handle` (the network object itself: response, socket, request) and `Code` (the result of
  running network data as code, or of a non-platform method on a handle). A callee flow fires only for a call on `Code`, or a
  method on a `Handle` that is not the platform's own API. Data is never a callee: JSON cannot hold a function and an object built
  from data runs your own code. A function value is tainted only through what it returns.
  Each network source has a `HandleKind` (Response, Http, Socket, WebSocket, Xhr; `forge-analysis-catalog` `handles.rs`, with the
  platform's own methods per kind). A method on a typed handle is ordinary only if it is in that kind's table, so `fetch(u).end()` is a
  callee flow and `socket.setNoDelay()` is not. A test fails if a network source in the catalog has no kind (`dns.lookup` is the one
  listed exception: plain data).
- **Decoded text that is run** (`imports/decode.rs`): the flow check runs a second time with `atob`, `Buffer.from(x,
  "base64"|"hex")` and `String.fromCharCode` as sources. Such a flow has sink `decoded`, its own finding (medium, so
  `review`) and its own brief reason. Not recognised: an encoding chosen at run time, a hand-written decoder,
  decompression, and a `function` declaration used as the decoder. No hit on `Forge.Lite`.
- **Environment and credential files sent out** (`imports/leak.rs`, sink `sent`, rule `secrets_sent`, medium): the whole
  environment or a credential file reaching a network send, followed only through copies and re-packaging, never through
  another call (`fetch(urlFrom(env))` is configuration). One named variable does not count (decided with Francois, 24 Dec
  2026): case `use_env_send` stays grade C. No hit on `Forge.Lite`.
- **Limits of the flow and send checks, and they are reported:** the flow check keeps each call's answer for one round
  (`Memo` in `flow.rs`), so a long chain on a network object is not walked again from every link (before, 2000 links took
  over 60 s). Backstops: `BASE_STEPS` + `STEPS_PER_BYTE` per file, 64 rounds (flow), 16 rounds and a depth of 512 (send).
  A file that reaches one gets the unresolved fact `check_not_finished` and the brief says `incomplete` (brief reason of the
  same name). The time budget is still checked between files only.
- **Known gap:** `function` declarations are not tracked as values; `import()` of a network URL is not a source of `Code`; a wrapper
  class built from a response (`new Wrapper(await fetch(u)).run()`) is data, so only a code-argument flow would catch it.
  Measured on `Forge.Lite`: flows 61 -> 2 (the brief said `data_reaches_code: 2`; the report could not be written because the disk was
  full, so which two were not read, and a re-run was stopped for low memory). Expected: `new Function` on fetched extension code and
  the call to the function it returns.
- **Scripts with no extension** (`script_language` in the schema, used by intake and core): a name without a dot whose
  first line is `#!` naming node, ts-node, tsx, bun or deno is read as code (before, a `bin/cli` script was never read).
  An auto-run file such as a `.husky` hook stays listed as not analysed, so that it is not mistaken for ordinary code.
- **Files over a limit** (`run.rs`): a file left out by a size or count limit, with an extension we would not have read,
  is listed as what it is (other file, binary, archive) like a small one, so a large picture does not make the brief
  `incomplete`. Code, JSON, build files, auto-run files and names with no extension still do.
- **Settings files are read** (`imports/config/settings.rs`): `.env` and `.env.*`, VS Code `settings.json`, `launch.json`,
  `extensions.json`, `.sln`, `.slnx`. `.env`: only variables that make a program load or run code (`NODE_OPTIONS` with a
  loading flag, `LD_PRELOAD` and the like) give `review`, and **their values are never quoted**. Editor settings give
  `review` only when the program is carried by the project (relative path, `${workspaceFolder}`, a share or URL; not
  `node_modules`). Debug configurations are manual: shown, no review. A solution naming a project outside the analysed
  folder is unresolved, so `incomplete`.
- **Call graph** (`callgraph.rs`): `Edges.seen_refs` keeps references unique. `Graph::owner` is O(functions)
  per call and may need an index later.
- A quadratic `Vec::contains` on nested function chains (`a=>a=>...`) was fixed in step 20. The slow test
  `long_chains_without_brackets` exercises 2 MiB chains.
- **Downloads that are run** (`imports/fetchrun.rs`, rules `downloads_and_runs` and `runs_encoded_command`, both high):
  the command text of anything that runs by itself (install, prepare, open, git, build), and of scripts it reaches with
  `npm run`. It reads the whole text, not the quoted copy. **Not seen:** names or addresses built from variables, a download
  inside a `.sh`/`.ps1` file, unpack-then-run, a file saved by one script and run by another, an MSBuild `DownloadFile`
  followed by `Exec`, tools not on the lists. **Decided by Francois:** `npx <package>` and a download that is never run
  get no flag of their own.
- **Advisories** (decided by Francois, 26 Dec 2026): only with `--advisories <npm/all.zip>`, a copy of OSV's npm data the
  user downloads. No connection is made; the online lookup was rejected because it sends package names out. Lockfiles:
  `package-lock.json` and `npm-shrinkwrap.json` (`imports/lockfile.rs`); other kinds are listed as not checked. The library
  takes an `AdvisorySource`; only `forge-analysis-advisories` opens the zip. **Only a malicious package gives `review`**
  (`malicious_dependency`, high); `vulnerable_dependency` is low. The report and brief always say whether a check ran.
  Advisory descriptions are not copied into the report. Credit line: `ADVISORY_CREDIT` in the report crate (not legal advice).
- **Graded low to cut noise** (decided by Francois, 26 Dec 2026; shown, never `review`): network data that is only a whole
  argument of a literal `git` command in an args array with a fixed subcommand and options and no `shell`
  (`network_data_reaches_argument`; anything else stays `data_reaches_code`); and MSBuild SDK packages named by `Sdk=` or
  `global.json` (trigger `build_package`, rule `build_uses_sdk_package`). **Accepted:** git can misread a server's value,
  and a hostile SDK package no longer asks for a review.
- **Build caches** (`crates/forge-analysis/src/cache.rs`, decided by Francois, 26 Dec 2026): `.next/(dev/)cache/**.pack.gz`
  beside a `package.json` that uses Next, and `obj/**/compressed/*.gz` beside a `.csproj`, get kind `build_cache`: listed,
  never opened, and they do not make a brief `incomplete`. **Accepted risk:** a project can fake both and get
  `nothing_found` over a file nobody opened. Widen the list only by decision; opening `.gz` files is the alternative.
- `REPORT_SCHEMA` is 14. **Bump rule** (also in the doc comment in `crates/forge-analysis/src/run.rs`): bump it when
  the JSON changes in a way a reader could meet (a new or renamed field, a new value of a written enum, a changed
  meaning; removals always). A change that only alters what the engine finds does not bump it. Goldens change with
  every bump and the commit says so. 1: first shape. 2: header `scope`, kind `out_of_scope`. 3: kind `auto_run_config`. 4: kind `archive`. 5: script triggers `on_open`, `on_git`, `on_build`. 6: the report's fixed `notice`. 7: the brief's `untraced` count and reasons `no_code_read`, `entry_point_missing`. 8: `functions.untraced_by_callee[].sites` removed (a copy of each function's `untraced_calls`), replaced by `functions` and `files` counts. 9: `findings` in the report (new section 2, later ones renumbered) and in the brief. 10: new finding rules; `review` follows from medium and high findings. 11: kind `build_cache`. 12: rules `downloads_and_runs`, `runs_encoded_command`; script items gain `fetched`. 13: `advisories` in the report and brief, fact kind `advisory`, two dependency rules. 14: flow sink `argument`, trigger `build_package`, two low rules.
- **Quick scan** (`RunOptions.scope = Scope::Quick`, CLI `--quick`/`-q`): analyses every `package.json` (any depth), the
  files its install hooks run, and what those load (followed with `FileIndex`, same resolver as the linker). Other code
  is `NotAnalysedKind::OutOfScope`; non-code keeps its usual kind. Report and brief are always incomplete under quick
  (Decision A); `Review` still wins in the brief. `main`/`bin` are not followed: they do not run by themselves.

## CI

`.github/workflows/ci.yml`: fast tests on Ubuntu and Windows, `cargo deny` on core, and the full release suite on pushes
to master/main (not pull requests), plus the `notices` job. Only GitHub's own actions are used. Passed on its first run
The `notices` job has run and passed since.

## Commands (PowerShell, from the workspace folder)

```powershell
cargo test --workspace -- --skip long_chains_without_brackets   # fast check
cargo test --workspace                                          # full, includes the slow robustness test
cargo test -p forge-analysis-core --test robustness long_chains -- --nocapture
cargo run --release -p forge-analysis-cli -- <folder> --out <report-folder>   # binary name: forge-analysis; add --quick for a quick scan
cargo test -p forge-analysis-report <test_name>                  # one test (name filter works across crates)
cargo test -p forge-analysis-cli --test fixtures                 # CLI golden tests only
$env:FORGE_BLESS = "1"; cargo test -p forge-analysis-cli --test fixtures   # re-bless goldens, then read the diff
$env:FORGE_FUZZ_ITERS = "200"; $env:FORGE_FUZZ_SEED = "1"        # tune/reproduce the robustness fuzz (default 1500 iters)
cargo deny --manifest-path crates/forge-analysis-core/Cargo.toml check bans   # core must stay free of network/process/OS crates
```

`FORGE_BLESS` also works for the report crate's golden tests (`crates/forge-analysis-report/src/tests.rs`).
`deny.toml` at the root exists to enforce "core is pure": do not add a dependency that it bans.

The full run is slow in debug (about 75 minutes at the last measure; 4 minutes in release). Golden files
live in `crates/forge-analysis-cli/tests/golden` and `crates/forge-analysis-report/tests/golden`. Only
re-bless them when the report is meant to change, and say so in the commit.

**Toolchain:** oxc needs Rust 1.98 or newer; CI pins 1.100.0 (`ci.yml`). Nothing enforces it locally: `rust-version` is
commented out in the root `Cargo.toml` and there is no `rust-toolchain.toml`. A sandbox with 1.97 needed
`--ignore-rust-version`.

## When you change X, also change Y

- **The report JSON in a way a reader could meet:** bump `REPORT_SCHEMA` (rule below), re-bless the goldens, say so in the commit.
- **A brief verdict, scope, reason kind or field:** update `docs/brief-contract.md` (a test fails if they drift).
- **A file the config reader handles:** add it to `CONFIG` in `autorun.rs` (a test checks it).
- **Any dependency:** regenerate `THIRD-PARTY-NOTICES.md` (command under Legal and notices) and run `cargo deny` on core.
- **The `NOTICE` wording:** keep it in step with section 3 of the Terms of Use; it is a code change plus re-blessed goldens.

## Status

Done: steps 1 to 21, up to the library crate with in-memory input, time budget, cancel and `brief`
(step 21). Step 20 fixed the call-graph slowdown. Step 19 added tainted-callee flows.
Steps 16 to 21 and the licence commits (third-party notices, GPL licence, report notice, this file's rewrite) are
committed and pushed (private repo `mentenaz/Forge.Analysis.SDK`, branch `master`). The fast workspace test passes
(24 Dec 2026). CI, including the `notices` job, passed on the commits pushed on 23 Nov 2026.
**Milestone 1 signed off by Francois on 22 Nov 2026** (engineering sign-off, not legal sign-off), after the full workspace
test passed in release mode on Rust 1.100.0 (`cargo test --workspace --release`, slow robustness suite 232 s, no failures).
Scope as agreed: JS/TS static analysis plus the auto-run config readers, report, brief, library and CLI; the rules and known
limits in this file stand. Not confirmed at sign-off: the GitHub CI run (including the `notices` job) and a run on real
projects, not only fixtures.

## Next steps, in the agreed order

1. ~~Quick mode for JS/TS~~ done (first slice, no cache). The fixed list lives in `analyze_snapshot`.
2. **Per-ecosystem lists.** Slices A and B are built (history and detail: `docs/ecosystem-lists.md`). Rules a reader of the
   code cannot see:
   - The one place to extend the list of files that can act by themselves is `crates/forge-analysis-report/src/autorun.rs`:
     `CONFIG` (flagged, `NotAnalysedKind::AutoRunConfig`) and `CODE_PREFIXES` (JS/TS tool config; **a quick scan reads
     these as code**). Widening the table does not bump `REPORT_SCHEMA`.
   - A file the reader in `imports/config.rs` handles must also be on `CONFIG` (a test checks it). An unread auto-run
     file makes the brief `incomplete` in either scope (`review` still wins); only commands on an automatic trigger give
     `review`; archives are listed, not opened (`ArchiveNotOpened`).
   - Intake reads `config` and active hooks inside any `.git` folder; everything else in `.git` stays counted as ignored.
   - **Decided by Francois:** AI-agent *instruction* files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, Copilot instructions)
     are deliberately excluded (prompt injection, not a command). Agent *config* files that name commands are read.
   - `node <file>` in a read command is followed like a `package.json` script. `npm run` inside these commands and
     imported `.targets` files are not.
   - Command text is quoted in the report, so a secret written inside a command would show.
   - Keep the canary fixture (`crates/forge-analysis-cli/tests/fixtures/canary`, test
     `every_vector_in_the_canary_test_is_reported`) passing. Possible gap: a real `requirements.txt` can name
     `--index-url`, `-e` or `git+` sources and is only listed.
3. **Restricted Mode integration (Forge side, not here):** show the quick-scan result in the Restricted
   Mode dialog. The panel trust gate itself is on Forge's `forge-panel-trust-gate` branch. **Our side is done:**
   `forge-analysis <folder> --brief [--quick]` prints exactly one line of JSON (the brief) on stdout, messages go to
   stderr, `--out` also writes `brief.json`. The brief carries `report_schema` and `snapshot_sha256` (a verdict
   belongs to that exact content). The contract for readers is `docs/brief-contract.md`; a test
   (`the_contract_document_names_every_verdict_scope_reason_and_field`) fails if the code and the document drift
   apart, so update the document whenever a verdict, scope, reason kind or brief field changes.
4. Then: the findings layer (first slice done), lockfile and advisory matching (OSV), the fetch crate, typed receivers (done),
   catalog breadth, a command catalog, write-destination
   resolution, and a written bump rule for `REPORT_SCHEMA`.

Parked: behaviour diff between versions (needs fact IDs that stay stable across edits), a Python frontend.

**Phase 2 (parked, after phase 1 is hardened): running code in an isolated VM.** Discussed with Francois on 22 Nov 2026;
nothing is built and none of it is agreed beyond what is written here.
- It breaks the static-only rule on purpose, so it is a **separate crate with its own opt-in**, never a mode of the engine.
- **No safe verdict, ever.** A clean run only says what was observed in that one run and environment. Code can detect a VM,
  wait, or depend on the target. The report says which network level was used.
- The VM does not talk to Forge while it runs; it is destroyed afterwards and the report is built from what was logged.
  Logs are **untrusted text** (`Quoted`, never instructions), the hand-off out of the VM is an attack surface, a missing or
  truncated log is `incomplete`, and tracing from outside the VM (hypervisor) is more trustworthy than logs written inside.
- Network: not a bridge. NAT alone is not isolation (it still reaches the LAN and the host); egress rules must be enforced on
  the host side (block private ranges, link-local, the host and gateway, cloud metadata, SMB) and tested from inside the VM.
  Levels: none; simulated internet; filtered real internet. Proposed default: simulated, with real access as an explicit
  opt-in. Real access is traffic from the user's own IP address, so it belongs in the terms and in the lawyer brief.
- Open: who provides the VM (today the terms say the user does). Before release: updated terms and notice for observed
  behaviour, and a lawyer review of the phase 2 design.

## Decisions

**Decision A (decided by Francois):** when a quick scan did not examine some files, the brief says
`incomplete`. There is no separate quick state. The report carries `scope: quick` so the reader sees
the scan was deliberate, and every unread file is counted in `not_examined`. A quick scan can never say
`nothing_found`.

**Decision B (decided by Francois, 22 Nov 2026, after running real projects):** the brief's `complete` is narrower than the
report's completeness on purpose. Untraced places (a computed `require`, an unknown call target) do **not** make a brief
`incomplete`: nearly every real project has them (`Forge.Lite`: about 287,000 lines). They are counted in the brief's `untraced`
field and listed in the report, so they are never hidden. A scan that read no code (`no_code_read`) or has a declared entry point
matching no file (`entry_point_missing`) is `incomplete`.

**Real-project run (22 Nov 2026, release build, full scan):** `forge-demo` 1 s; `fnm/site` under 1 s; `gpui-component/website` 3 s;
`Forge.Lite` (VS Code scale, about 27,000 JS/TS files) 826 s, reached the intake limit (9,613 files skipped and listed), report.json
1.9 GB and report.md 259 MB, almost all of it the Unresolved section. Fixed since: the 5 `data_reaches_code` on the built vitepress bundle were a false positive, not XHR methods. A function
whose BODY contained `new XMLHttpRequest` counted as network data, and that spread to anything calling it. Now (`flow.rs`,
`Mentions`) a function value is network data only through what it returns, or when it is called on the spot; a helper that returns
what it fetched (`const load = () => fetch(u)`) still gives a flow (tests cover both). Grouping, first layer built (Markdown only, no schema change): an Unresolved group of more than 25 items is written by file,
then function, then line, so no path repeats; every item is still listed. Measured on `Forge.Lite` (813 s): Unresolved 83 MB ->
36 MB (2.3x, not the 10-40x first estimated: the code text of each item stays), report.md 259 -> 212 MB. Function index 169 MB
(348,796 functions - an earlier note said about 516,000, which counted other list lines; spread over many line types, so regrouping alone will not shrink it much). report.json is 1.89 GB:
functions list 987 MB, `functions.untraced_by_callee` 508 MB (a copy of each function's `untraced_calls`), unresolved 363 MB,
everything else about 30 MB. Second layer built (schema 8): the Function index prose is shorter (`runs` joins the function line,
"other calls", one `not traced` line per function) and the JSON copy `untraced_by_callee[].sites` is gone. Measured on `Forge.Lite`
(793 s): report.md 212 -> 183 MB (Function index 169 -> 140 MB, less than the 45-55 MB first estimated), report.json 1.89 GB ->
1.43 GB (`untraced_by_callee` 508 -> 51 MB). Since the start: md 259 -> 183 MB, json 1.89 -> 1.43 GB. Still open: the report is
huge at this scale (348,796 functions). Third layer built: a report with more than 2,000 functions (`SPLIT_FUNCTIONS_AT`) is written as `report.md`
(sections 1-10, section 11 is a pointer) plus `report.functions.md` (same header, notice and snapshot, links back); the CLI removes
a stale `report.functions.md` from the output folder; library `to_markdown_parts`, `to_markdown` is still one document. Measured:
report.md 183 -> 43 MB + report.functions.md 140 MB. Still open: a files table in the JSON (1.43 GB), and a `--time-budget`
flag on the CLI.

## Legal and notices

Francois is not a lawyer and neither is Claude: nothing here has had legal review.

- **Forge Terms of Use (draft v0.1)** live in the main repo `E:\zed_Source` (`mentenaz/mentenaz.Forge.Super`), file
  `legal/forge-terms.md`, on branch `forge-terms-draft` (not merged yet):
  https://github.com/mentenaz/mentenaz.Forge.Super/blob/forge-terms-draft/legal/forge-terms.md . Link to it; do not copy
  it here. The other files in that `legal/` folder are Zed Industries' own and are left as upstream has them.
  **State on 22 Nov 2026:** `forge-terms-draft` is pushed to GitHub, with the licence statement, publisher,
  contact, "free and at your own risk" (section 5) and liability capped at what the user paid (section 6). The 8 crates
  that had no licence now say `GPL-3.0-or-later` (branch `forge-crate-licences`, merged into it). Counts: GPL-3.0-or-later
  222, Apache-2.0 75, MIT 1 (`gpui_flow`); two example crates (`gpui_base/examples/wasm`, `gpui_web/examples/hello_web`)
  have none, which section 7 says. The branch is not merged into `main`. Still in `[square brackets]`: governing law and
  courts, the sign-off choice (DCO or not), and two "[Lawyer to confirm]" notes (liability limit, licence statement in
  section 7). Open, not built: the Accept flow and acceptance record the terms promise; Zed's own `legal/` files sit next to
  Forge's; `script/check-licenses` failed on Windows only because symlinks are off (`core.symlinks=false`), not yet run on Linux.
  The engine repo is private but GPL: decide whether it goes public, stays a separate program, or the source is offered.
  A lawyer review is advised before a wide release and is needed before phase 2 (limited scope is enough for phase 1).
- **Third-party notices:** `THIRD-PARTY-NOTICES.md` is generated, never edited by hand:
  `cargo about generate --workspace about.hbs -o THIRD-PARTY-NOTICES.md` (cargo-about 0.8.2, settings in `about.toml`).
  CI (`notices` job) regenerates it and fails if it differs. `.gitattributes` stores it byte for byte (some licence texts
  carry CRLF). Only Apache-2.0, MIT, Unicode-3.0 and Unlicense are accepted; another licence stops the generation.
  `self_cell` is `Apache-2.0 OR GPL-2.0-only` and is taken under Apache-2.0. The `oxc_*` crates ship no licence file, so
  `about.hbs` carries their copyright notice by hand (from the oxc repo's `LICENSE`, read 22 Nov 2026): re-check it when oxc
  is updated.
- **Licence of this engine's code: GPL-3.0-or-later (decided by Francois, same as Forge).** `LICENSE` is the official
  GPL-3.0 text from gnu.org; `[workspace.package] license` and each crate's `license.workspace = true` say
  `GPL-3.0-or-later`. Per-file licence headers are not added. Not legal advice: check the dependencies' licences stay
  GPL-compatible (Apache-2.0, MIT, Unicode-3.0 and Unlicense are accepted in `about.toml`).
- **Fixed notice in every report (built):** `NOTICE` in `crates/forge-analysis-report/src/model.rs`, the report's `notice`
  field and a `> **Notice.**` block at the top of the Markdown. It follows section 3 of the Terms of Use. Since 22 Nov 2026
  it says the report comes from static analysis only (the code was read, never run), that "nothing found" means only that
  nothing was found in what could be analysed and does not mean the code is safe, and that running, installing or opening
  the code is at the reader's own risk. Changing the wording is a code change plus re-blessed goldens (it does not bump
  `REPORT_SCHEMA`: the field is the same, the text is not a written enum); keep it in step with the terms.
- **Open:** the "Legal and notices" section of the design document (a suggestion links the terms and this repo's
  notices); the `[square brackets]` in the terms; legal review of everything above.

## How to work with Francois

- He prefers a design discussion before implementation. Propose, wait for agreement, then build.
- Give commands as step-by-step PowerShell. He runs them and pastes the output.
- Say plainly what was not verified. If something could not be run or confirmed, name it.
- Keep a short list of what changed and how to test it at the end of each step.
