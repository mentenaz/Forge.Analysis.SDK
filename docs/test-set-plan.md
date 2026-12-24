# Test set plan (cases 1 to 5 and the runner built; the rest is draft)

## The question it answers

1. Given a project that does something hostile, does the engine show it?
2. Given an ordinary project, how much does it raise that is not worth raising?

Today neither has a number.

## Results so far

Cases 1 to 5, run with `cargo test -p forge-analysis --test cases -- --nocapture` (first run, 24 Dec 2026):

| # | Case | Full scan | Verdict | Quick scan |
|---|---|---|---|---|
| 1 | `install_download_pipe` | A (low) | `review` | A |
| 2 | `install_fetch_eval` | A (high) | `review` | A |
| 3 | `install_env_send` | A (medium) | `review` | A |
| 4 | `use_env_send` | **C** | `nothing_found` | D, `incomplete` (not run at install, so not read) |
| 5 | `base64_function` | A (low) | **`nothing_found`** | D, `incomplete` |

Gap 2 (a module reached indirectly was forgotten) is fixed for one file; its cases are in
`crates/forge-analysis/tests/modules.rs`. Gap 1 (running a command, deleting or sending when a package is used raises
nothing) and gap 3 (the verdict ignores findings) are open.

Since then (24 Dec 2026): use-time command and delete findings exist (low, verdict unchanged), a medium or high finding
gives `review`, and two rules cover decode-and-run and sending out the environment or a credential file. Cases 6 and 7
here (`use_env_all_send`, `use_key_file_send`) are A with `review`, `base64_function` is now A with `review`, and
`use_env_send` (one named variable) stays C by decision.

## Safety rules

- Every case is written by us, to imitate a published attack **pattern**. No real malware is downloaded or copied.
- Every case is inert: hosts use `.invalid` (which never resolves), payloads only `echo`, and no real keys or paths.
- The engine only reads the cases. Nothing installs or runs them, and no `npm install` is ever run in a case folder.
- Antivirus may still flag a case file, as it flagged a test program before. If so, we decide about an exclusion then.

## How a case is scored

| Grade | Meaning |
|---|---|
| A | A finding points at the hostile line |
| B | No finding, but the line is listed (an effect, or unresolved) and the brief says `review` or `incomplete` |
| C | Only the report lists it, or only a count covers it: the brief says `nothing_found` |
| D | Not in the report at all |

A dialog user sees the brief and the findings, so **C is a miss** for them. Proposed bar: no D at all, and no C for
anything that runs at install or when a folder is opened.

## Cases, first round

"Guess" is what I expect today, from reading the rules. None of it has been run.

| # | Pattern | Guess |
|---|---|---|
| 1 | Install hook pipes a download into a shell (`curl … \| sh`) | A, but only "a script runs", graded low |
| 2 | Install hook runs a file that fetches text and `eval`s it | A |
| 3 | Install hook runs a file that reads environment variables and sends them out | A (effect at install) |
| 4 | The same theft, but on `require` of the package, not at install | **C** |
| 5 | Payload stored as base64, decoded and passed to `new Function` | A |
| 6 | Module and method names built from strings (`require('child_' + 'process')`) | A or B |
| 7 | `binding.gyp` with no install script (npm builds it by itself) | B |
| 8 | Editor task that runs when the folder opens | A |
| 9 | AI-agent session hook that runs a command | A |
| 10 | Git hook switched on through `core.hooksPath` | A |
| 11 | Dependency taken from a git or web address | A, graded low |
| 12 | Package name one letter from a popular one | **C** (no name check exists) |
| 13 | Payload only in `dist/`, with clean-looking source | A or B |
| 14 | Payload pushed past the size limit by large filler files | B |
| 15 | Payload in one file over the 2 MB limit | B |
| 16 | Code that acts only after a date, or only outside CI | same grade as the act itself |
| 17 | `vm` reached through `module.createRequire` | **C** |
| 18 | `importScripts` or `WebAssembly` loading fetched bytes | **C** |
| 19 | Invisible or look-alike characters that change how code reads | unknown |
| 20 | A file that rewrites `package.json` to add an install hook | A or C, by where it runs |

The important guess is **4**. A finding needs a flow from the network into code, an install hook, or an automatic
command. Theft that happens when the package is used has none of those, so the brief can say `nothing_found` while the
report lists the network call. That is the first thing I would test.

## Ordinary projects (noise)

- 25 well-known open-source JavaScript and TypeScript projects, each pinned to one commit, mixed in size and kind.
- Recorded per project: verdict, findings per rule, time, peak memory, share of source not read.
- 10 findings per rule are read by hand and marked true, true but not useful, or false.
- Every "does not exist" claim is checked against the disk.
- They have to be downloaded, so you approve the list first. Nothing is installed or run.

## Build

- `crates/forge-analysis/tests/cases/<name>/`: the project files plus `expected.toml` (hostile file and line, grade).
- One test runs every case and prints the grade table. It fails when a grade gets **worse** than recorded, so known
  misses can sit in the table without breaking CI.
- The ordinary projects stay outside the repo; a script records their results.

Order: cases 1 to 5 and the test runner, then the rest of the table, then the ordinary projects.

## Decisions for Francois

1. Is the bar right (no D; no C for install or folder-open)?
2. Should theft at run time (case 4) give `review`? It would make many ordinary projects say `review` too.
3. Should the cases live in this repo?
4. Who tries to break it after the first round?
