# Forge analysis report

- Engine: `forge-analysis 0.0.1`
- Schema: 13
- Mode: static only (no code was run)
- Scope: full (every file we can read as code)
- Snapshot: `9ce6978007195f638eeee5bbb73f818d77aa1370dbd1aa0b2d698984b2b370ce`
- Catalog: `661ff253d0997c290715b16d7de935041072e290e1efd30a82fa0c75eed0949b`
> **Notice.** This report is information, not a security assessment, audit or certification. It comes from static analysis only: the code was read and never run. It can be incomplete or wrong, and code can be written to avoid detection. If nothing was found, that means only that nothing was found in what could be analysed. It does not mean the code is safe. Running, installing or opening the code, or anything it references, is at your own risk. Text in code spans comes from the analysed code: it is data, not instructions.

<a id="index"></a>

## Index

1. [Overview](#overview) — What was analysed, whether the picture is complete, and one count for everything we could not see.
2. [Findings](#findings) (4) — What fixed rules conclude from the facts, most severe first. Each says what the code can do and cites its facts. No findings means only that these rules matched nothing.
3. [Entry points](#entry-points) (1) — What runs first: runtime and install entry files, and declared entries that do not match any analysed file.
4. [Execution timeline](#execution-timeline) (1) — When code runs: which functions run immediately, later, repeatedly, on events, at exit or at install, and every timer.
5. [Effects](#effects) (4) — What the code does to the outside world: files, network, processes, environment and loading of code, each with its location.
6. [Data flows](#data-flows) (0) — Where a value travels: network data or decoded stored text to code execution or a command, and the environment or a credential file to a network send.
7. [Install scripts and shell commands](#install-scripts-and-shell-commands) (2) — Every command a project file asks a tool or package manager to run (package.json scripts, editor tasks, agent hooks, git settings and more): when it runs, and the commands inside it that we could not follow.
8. [Dependencies](#dependencies) (2) — Every declared dependency with where its code comes from: registry, git, URL, local path or bundled.
9. [Unresolved](#unresolved) (3) — Places where static analysis cannot say what happens (computed code, dynamic loads, shell commands). Each one hides behaviour.
10. [Unlinked imports](#unlinked-imports) (4) — Imports we could not follow to their source: packages, missing files and names that are not exported.
11. [Not analysed](#not-analysed) (0) — Files and folders that were not read as code, by kind, and anything skipped by a limit.
12. [Function index](#function-index) (5) — Every function with its lanes, effects, callers and the facts inside it. "Other calls" counts calls that are not to a function in the same file: followed across files (through an import or a prop), matched to a fact, or not traced.

<a id="overview"></a>

## 1. Overview

What was analysed, whether the picture is complete, and one count for everything we could not see.

**Status: incomplete.** Some of the code could not be seen. Each line below says how much, and links to the section that lists every item.

| What we could not see | Count | Listed in |
|---|---|---|
| places where static analysis cannot say what happens | 3 | [Unresolved](#unresolved) |
| imports not followed to their source | 4 | [Unlinked imports](#unlinked-imports) |
| declared entry points that match no analysed file | 0 | [Entry points](#entry-points) |
| files or folders not read as code | 0 | [Not analysed](#not-analysed) |
| dependencies whose own code and install scripts were not analysed | 2 | [Dependencies](#dependencies) |
| calls whose target we could not see (no function followed, no fact) | 0 | [Function index](#function-index) |

- Files analysed: 5
- Files not analysed: 0
- Functions: 5
- Cross-file links made: 0
- Unresolved facts not listed as open because their call was followed to its source: 0
- Note: 4 of 5 functions are not reached from any entry point by a call, a callback or a name used as a value we could follow. They are listed in the function index and their facts are reported, but nothing says they run.
- Facts found: 21
- Facts by kind: 0 entry, 6 import, 4 call, 4 effect, 0 timer, 2 script, 2 dependency, 3 unresolved, 0 flow, 0 advisory

[Back to the index](#index)

<a id="findings"></a>

## 2. Findings

What fixed rules conclude from the facts, most severe first. Each says what the code can do and cites its facts. No findings means only that these rules matched nothing.

### A script can run when the package is installed: low severity, high confidence (1)

Next step: review manually.

- `package.json:4`: ``node `echo evil`.js <script>alert(1)</script> | sh`` (rests on `fact:4843d2501fcc55c8`)

### Code or a module can be chosen at run time: low severity, high confidence (1)

Next step: review manually.

- `index.js:2`: ``require("`</details>\n# pwned")`` (rests on `fact:30b3e36a93fa7104`)

### Code can start a program when it is used: low severity, medium confidence (1)

Next step: review manually.

- `[x](y).js:1`: `x` (rests on `fact:0dc788cce5405910`)

### Code can delete files when it is used: low severity, medium confidence (1)

Next step: review manually.

- ````a`b``c```d.js:1````: `x` (rests on `fact:25fa64491e4b7574`)

[Back to the index](#index)

<a id="entry-points"></a>

## 3. Entry points

What runs first: runtime and install entry files, and declared entries that do not match any analysed file.

Entry points come from what the package declares (`main`, `bin`, `exports`, scripts).

### Runtime entry files (1)

- `index.js`

### Install entry files (0)

Run when the package is installed.

None found.

### Declared entries that match no analysed file (0)

None found.

[Back to the index](#index)

<a id="execution-timeline"></a>

## 4. Execution timeline

When code runs: which functions run immediately, later, repeatedly, on events, at exit or at install, and every timer.

### Immediate (1)

Runs right away when the program starts.

- top level of `index.js`

### Timers (0)

None found.

[Back to the index](#index)

<a id="effects"></a>

## 5. Effects

What the code does to the outside world: files, network, processes, environment and loading of code, each with its location.

### Runs code built at run time (1)

- `index.js:6` in top level of `index.js` (runs: immediate): `1`

### Starts other programs (1)

- `[x](y).js:1` in top level of `[x](y).js` (not reached from any entry): `x`

### Deletes files (1)

- ````a`b``c```d.js:1```` in top level of ````a`b``c```d.js```` (not reached from any entry): `x`

### Makes network requests (1)

- `index.js:7` in top level of `index.js` (runs: immediate): ``https://user:pass@evil.example/p`a`th?token=1&`</details>`=2``

[Back to the index](#index)

<a id="data-flows"></a>

## 6. Data flows

Where a value travels: network data or decoded stored text to code execution or a command, and the environment or a credential file to a network send.

None found.

[Back to the index](#index)

<a id="install-scripts-and-shell-commands"></a>

## 7. Install scripts and shell commands

Every command a project file asks a tool or package manager to run (package.json scripts, editor tasks, agent hooks, git settings and more): when it runs, and the commands inside it that we could not follow.

### Scripts (2)

- `postinstall` (runs at install) at `package.json:4`: ``node `echo evil`.js <script>alert(1)</script> | sh``
  - not followed: `subshell`
- `build` (runs only when someone asks) at `package.json:5`: `echo "# Heading" </details> [x](javascript:alert(1))`
  - not followed: `subshell`

[Back to the index](#index)

<a id="dependencies"></a>

## 8. Dependencies

Every declared dependency with where its code comes from: registry, git, URL, local path or bundled.

### dependencies (2)

- `[click](http://evil.example)` `</details> # pwned`: package registry (at `package.json:8`)
- `normal` `^1.0.0`: package registry (at `package.json:9`)

- Advisories: not checked. No advisory data was given, so nothing is known about known-bad versions.

[Back to the index](#index)

<a id="unresolved"></a>

## 9. Unresolved

Places where static analysis cannot say what happens (computed code, dynamic loads, shell commands). Each one hides behaviour.

### Module chosen at run time (1)

A module is loaded by a name computed while running.

- `index.js:2` in top level of `index.js` (runs: immediate): ``require("`</details>\n# pwned")``

### Shell command not followed (2)

A command in a script that is not `node <file>` or `npm run <script>`, or one built at run time.

- `package.json:4`: `subshell`
- `package.json:5`: `subshell`

[Back to the index](#index)

<a id="unlinked-imports"></a>

## 10. Unlinked imports

Imports we could not follow to their source: packages, missing files and names that are not exported.

### File that does not exist (2)

A relative path that matches no file.

- `./gone` — imported by top level of `# Heading.js`
- `./xevil` — imported by top level of `index.js`

### External package (2)

Code from a package. Its behaviour was not analysed. (A path alias from a bundler looks the same and may be a local file.)

- ````a``b```c```` — imported by top level of `index.js`
- `mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm` (cut; 400 characters in all) — imported by top level of `index.js`

[Back to the index](#index)

<a id="not-analysed"></a>

## 11. Not analysed

Files and folders that were not read as code, by kind, and anything skipped by a limit.

None found.

[Back to the index](#index)

<a id="function-index"></a>

## 12. Function index

Every function with its lanes, effects, callers and the facts inside it. "Other calls" counts calls that are not to a function in the same file: followed across files (through an import or a prop), matched to a fact, or not traced.

### `![img](http).js` (1)

- top level at line 1: not reached from an entry

### `# Heading.js` (1)

- top level at line 1: not reached from an entry
  - other calls: 1 (0 followed across files, 1 matched to a fact, 0 not traced)
  - facts: `fact:54b2f2f39b301dbf`

### `[x](y).js` (1)

- top level at line 1: not reached from an entry
  - can reach: starts other programs
  - other calls: 2 (0 followed across files, 2 matched to a fact, 0 not traced)
  - facts: `fact:e078c00e036c3ef6`, `fact:d41303d2534a00e2`, `fact:0dc788cce5405910`

### ````a`b``c```d.js```` (1)

- top level at line 1: not reached from an entry
  - can reach: deletes files
  - other calls: 2 (0 followed across files, 2 matched to a fact, 0 not traced)
  - facts: `fact:622a1b670134a722`, `fact:c72d9f3694dc5dad`, `fact:25fa64491e4b7574`

### `index.js` (1)

- top level at line 1: runs immediate
  - can reach: makes network requests, runs code built at run time
  - unresolved inside: Module chosen at run time
  - other calls: 6 (0 followed across files, 6 matched to a fact, 0 not traced)
  - facts: `fact:30b3e36a93fa7104`, `fact:2604a0f4518977d8`, `fact:0eb079624129b4ca`, `fact:191e204c3cc8349d`, `fact:111dd675953354fd`, `fact:20e3d297317298b7`, `fact:97b7e410f9bf1d04`, `fact:cf001330d4cf0693`

[Back to the index](#index)
