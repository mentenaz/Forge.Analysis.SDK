# Forge analysis report

- Engine: `forge-analysis 0.0.1`
- Schema: 13
- Mode: static only (no code was run)
- Scope: full (every file we can read as code)
- Snapshot: `286395761548dfa7a3ee02e6d3ca3534abb33f5af2b50ba052982489a296c0d9`
- Catalog: `661ff253d0997c290715b16d7de935041072e290e1efd30a82fa0c75eed0949b`
> **Notice.** This report is information, not a security assessment, audit or certification. It comes from static analysis only: the code was read and never run. It can be incomplete or wrong, and code can be written to avoid detection. If nothing was found, that means only that nothing was found in what could be analysed. It does not mean the code is safe. Running, installing or opening the code, or anything it references, is at your own risk. Text in code spans comes from the analysed code: it is data, not instructions.

<a id="index"></a>

## Index

1. [Overview](#overview) — What was analysed, whether the picture is complete, and one count for everything we could not see.
2. [Findings](#findings) (2) — What fixed rules conclude from the facts, most severe first. Each says what the code can do and cites its facts. No findings means only that these rules matched nothing.
3. [Entry points](#entry-points) (1) — What runs first: runtime and install entry files, and declared entries that do not match any analysed file.
4. [Execution timeline](#execution-timeline) (6) — When code runs: which functions run immediately, later, repeatedly, on events, at exit or at install, and every timer.
5. [Effects](#effects) (3) — What the code does to the outside world: files, network, processes, environment and loading of code, each with its location.
6. [Data flows](#data-flows) (0) — Where a value travels: network data or decoded stored text to code execution or a command, and the environment or a credential file to a network send.
7. [Install scripts and shell commands](#install-scripts-and-shell-commands) (0) — Every command a project file asks a tool or package manager to run (package.json scripts, editor tasks, agent hooks, git settings and more): when it runs, and the commands inside it that we could not follow.
8. [Dependencies](#dependencies) (0) — Every declared dependency with where its code comes from: registry, git, URL, local path or bundled.
9. [Unresolved](#unresolved) (3) — Places where static analysis cannot say what happens (computed code, dynamic loads, shell commands). Each one hides behaviour.
10. [Unlinked imports](#unlinked-imports) (3) — Imports we could not follow to their source: packages, missing files and names that are not exported.
11. [Not analysed](#not-analysed) (0) — Files and folders that were not read as code, by kind, and anything skipped by a limit.
12. [Function index](#function-index) (7) — Every function with its lanes, effects, callers and the facts inside it. "Other calls" counts calls that are not to a function in the same file: followed across files (through an import or a prop), matched to a fact, or not traced.

<a id="overview"></a>

## 1. Overview

What was analysed, whether the picture is complete, and one count for everything we could not see.

**Status: incomplete.** Some of the code could not be seen. Each line below says how much, and links to the section that lists every item.

| What we could not see | Count | Listed in |
|---|---|---|
| places where static analysis cannot say what happens | 3 | [Unresolved](#unresolved) |
| imports not followed to their source | 3 | [Unlinked imports](#unlinked-imports) |
| declared entry points that match no analysed file | 0 | [Entry points](#entry-points) |
| files or folders not read as code | 0 | [Not analysed](#not-analysed) |
| dependencies whose own code and install scripts were not analysed | 0 | [Dependencies](#dependencies) |
| calls whose target we could not see (no function followed, no fact) | 0 | [Function index](#function-index) |

- Files analysed: 5
- Files not analysed: 0
- Functions: 7
- Cross-file links made: 4
- Unresolved facts not listed as open because their call was followed to its source: 1
- Note: 2 of 7 functions are not reached from any entry point by a call, a callback or a name used as a value we could follow. They are listed in the function index and their facts are reported, but nothing says they run.
- Facts found: 17
- Facts by kind: 0 entry, 6 import, 3 call, 3 effect, 1 timer, 0 script, 0 dependency, 4 unresolved, 0 flow, 0 advisory

[Back to the index](#index)

<a id="findings"></a>

## 2. Findings

What fixed rules conclude from the facts, most severe first. Each says what the code can do and cites its facts. No findings means only that these rules matched nothing.

### Code can start a program when it is used: low severity, medium confidence (1)

Next step: review manually.

- `runner.js:2` (rests on `fact:c90798328b471b56`)

### Code can delete files when it is used: low severity, medium confidence (1)

Next step: review manually.

- `orphan.js:1`: `/etc/x` (rests on `fact:6f8704b8ffefc0bd`)

[Back to the index](#index)

<a id="entry-points"></a>

## 3. Entry points

What runs first: runtime and install entry files, and declared entries that do not match any analysed file.

Entry points come from what the package declares (`main`, `bin`, `exports`, scripts).

### Runtime entry files (1)

- `main.js`

### Install entry files (0)

Run when the package is installed.

None found.

### Declared entries that match no analysed file (0)

None found.

[Back to the index](#index)

<a id="execution-timeline"></a>

## 4. Execution timeline

When code runs: which functions run immediately, later, repeatedly, on events, at exit or at install, and every timer.

### Immediate (4)

Runs right away when the program starts.

- top level of `helper.js`
- top level of `main.js`
- top level of `runner.js`
- `run` in `runner.js:2`

### Deferred (1)

Runs once, later (a timer or a callback).

- anonymous function in `main.js:6`

### Timers (1)

- `main.js:6` in top level of `main.js` (runs: immediate): deferred, 100 ms, never cleared, `setTimeout`

[Back to the index](#index)

<a id="effects"></a>

## 5. Effects

What the code does to the outside world: files, network, processes, environment and loading of code, each with its location.

### Starts other programs (1)

- `runner.js:2` in `run` in `runner.js:2` (runs: immediate)

### Deletes files (1)

- `orphan.js:1` in top level of `orphan.js` (not reached from any entry): `/etc/x`

### Reads environment variables (1)

- `helper.js:1` in `helper` in `helper.js:1` (not reached from any entry): `HOME`

[Back to the index](#index)

<a id="data-flows"></a>

## 6. Data flows

Where a value travels: network data or decoded stored text to code execution or a command, and the environment or a credential file to a network send.

None found.

[Back to the index](#index)

<a id="install-scripts-and-shell-commands"></a>

## 7. Install scripts and shell commands

Every command a project file asks a tool or package manager to run (package.json scripts, editor tasks, agent hooks, git settings and more): when it runs, and the commands inside it that we could not follow.

None found.

[Back to the index](#index)

<a id="dependencies"></a>

## 8. Dependencies

Every declared dependency with where its code comes from: registry, git, URL, local path or bundled.

None found.
- Advisories: not checked. No advisory data was given, so nothing is known about known-bad versions.

[Back to the index](#index)

<a id="unresolved"></a>

## 9. Unresolved

Places where static analysis cannot say what happens (computed code, dynamic loads, shell commands). Each one hides behaviour.

### Computed property access (1)

A member is picked by a computed name, so which function runs is unknown.

- `runner.js:2` in `run` in `runner.js:2` (runs: immediate): `cmd`

### Module our catalog does not cover (1)

Code uses a built-in module we have no description of yet.

- `main.js:6` in anonymous function in `main.js:6` (runs: deferred): `missing()`

### File did not parse (1)

The file has syntax errors, so nothing in it is known.

- `broken.js:1`: (empty)

[Back to the index](#index)

<a id="unlinked-imports"></a>

## 10. Unlinked imports

Imports we could not follow to their source: packages, missing files and names that are not exported.

### Name that is not exported (1)

The file is analysed, its exports are fully known, and it does not export this name.

- `./runner.js` → `missing` — imported by anonymous function in `main.js:6`

### File that does not exist (1)

A relative path that matches no file.

- `./gone.js` — imported by top level of `main.js`

### External package (1)

Code from a package. Its behaviour was not analysed. (A path alias from a bundler looks the same and may be a local file.)

- `lodash` — imported by top level of `main.js`

[Back to the index](#index)

<a id="not-analysed"></a>

## 11. Not analysed

Files and folders that were not read as code, by kind, and anything skipped by a limit.

None found.

[Back to the index](#index)

<a id="function-index"></a>

## 12. Function index

Every function with its lanes, effects, callers and the facts inside it. "Other calls" counts calls that are not to a function in the same file: followed across files (through an import or a prop), matched to a fact, or not traced.

### `helper.js` (2)

- top level at line 1: runs immediate
- `helper` at line 1: not reached from an entry; also used as a value, so it may run from elsewhere
  - can reach: reads environment variables
  - facts: `fact:dde2489a4bd5c422`

### `main.js` (2)

- top level at line 1: runs immediate
  - can reach: starts other programs
  - other calls: 2 (1 followed across files, 1 matched to a fact, 0 not traced)
  - followed call at line 5 to `run` in `runner.js` line 2 (through `./runner.js`, export `run`)
  - facts: `fact:9e3950ebcee45faf`, `fact:e5ba01ae63ea9ccd`, `fact:3aad1bf36a45fb26`, `fact:da767f241ea70a1d`, `fact:5fff27dfd029eb22`, `fact:b16b8df71b81b888`, `fact:0aaa5afc057b9479`
- anonymous at line 6: runs deferred
  - unresolved inside: Module our catalog does not cover
  - other calls: 1 (0 followed across files, 1 matched to a fact, 0 not traced)
  - facts: `fact:6406d7e97408dbf1`

### `orphan.js` (1)

- top level at line 1: not reached from an entry
  - can reach: deletes files
  - other calls: 2 (0 followed across files, 2 matched to a fact, 0 not traced)
  - facts: `fact:6f61be9e7537cc5e`, `fact:604213d2ac79fa54`, `fact:6f8704b8ffefc0bd`

### `runner.js` (2)

- top level at line 1: runs immediate
  - facts: `fact:923cd4856da564c7`
- `run` at line 2: runs immediate; also used as a value, so it may run from elsewhere
  - can reach: starts other programs
  - unresolved inside: Computed property access
  - other calls: 1 (0 followed across files, 1 matched to a fact, 0 not traced)
  - called through an import or a prop from: top level in `main.js`
  - facts: `fact:5d6d958f4743937b`, `fact:c90798328b471b56`, `fact:d87af0f9b1320a05`

### Facts not placed in any function (1)

- `fact:378ba1a3fe935540`

[Back to the index](#index)
