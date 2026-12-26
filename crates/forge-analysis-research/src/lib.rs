//! The findings layer: fixed rules over the facts a report holds. Pure: no file, network or
//! process access, and nothing here runs or reads the analysed code.
//!
//! A finding says what the code *can* do and cites the facts it rests on. No findings means only
//! that these rules matched nothing.

use forge_analysis_report::Report;
use forge_analysis_schema::{
    DependencySource, Effect, FactId, FetchedRun, Finding, FlowSink, Lane, Quoted, RuleId, ScriptTrigger, Span,
    UnresolvedReason,
};
use std::collections::{BTreeMap, BTreeSet};

/// A path that reads as test code: a test folder, or a `.test.` / `.spec.` file name. It is a label
/// for the reader only, never a reason to grade lower or leave something out: anyone can choose a
/// file name.
fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.split(['/', '\\']).rev();
    let name = parts.next().unwrap_or_default();
    name.contains(".test.") || name.contains(".spec.") || parts.any(|d| matches!(d, "test" | "tests" | "__tests__"))
}

/// Every finding of a report, most severe first, then most certain, then by rule and place.
pub fn findings(report: &Report) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    // Where the data of each flow finding came from, set once all are made.
    let mut origins: BTreeMap<FactId, Span> = BTreeMap::new();
    let mut add = |rule: RuleId, at: &Span, detail: Option<&Quoted>, support: Vec<FactId>| {
        let in_test = is_test_path(at.file.as_quoted().text());
        out.extend(Finding::new(rule, at.clone(), detail.cloned(), in_test, support));
    };

    // Code built or a module chosen at run time. One that sits inside a flow's sink is the same place
    // seen twice: the flow finding cites it, and it is not listed a second time.
    let chosen: Vec<_> = report
        .unresolved
        .iter()
        .filter(|g| matches!(g.reason, UnresolvedReason::Eval | UnresolvedReason::DynamicRequire))
        .flat_map(|g| &g.items)
        .collect();
    let mut chosen_by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (n, i) in chosen.iter().enumerate() {
        chosen_by_file.entry(i.at.file.as_quoted().text()).or_default().push(n);
    }
    let mut cited: BTreeSet<usize> = BTreeSet::new();

    // Where a process is started, so a flow into one is told from a flow into code.
    let spawns: BTreeSet<(&str, u32)> = report
        .effects
        .iter()
        .filter(|g| g.effect == Effect::ProcessSpawn)
        .flat_map(|g| &g.items)
        .map(|i| (i.at.file.as_quoted().text(), i.at.start_byte))
        .collect();
    for f in &report.flows {
        let rule = match f.sink {
            FlowSink::Callee => RuleId::CallsServerChosenCode,
            FlowSink::Code if spawns.contains(&(f.at.file.as_quoted().text(), f.at.start_byte)) => {
                RuleId::NetworkDataReachesCommand
            }
            FlowSink::Code => RuleId::NetworkDataReachesCode,
            FlowSink::Decoded => RuleId::DecodedTextRuns,
            FlowSink::Sent => RuleId::SecretsSent,
            FlowSink::Argument => RuleId::NetworkDataReachesArgument,
        };
        let mut support = vec![f.id.clone()];
        if matches!(f.sink, FlowSink::Code | FlowSink::Decoded) {
            for &n in chosen_by_file.get(f.at.file.as_quoted().text()).into_iter().flatten() {
                let at = &chosen[n].at;
                if at.start_byte >= f.at.start_byte && at.end_byte <= f.at.end_byte {
                    support.push(chosen[n].id.clone());
                    cited.insert(n);
                }
            }
        }
        origins.insert(f.id.clone(), f.origin.clone());
        add(rule, &f.at, f.detail.as_ref(), support);
    }

    for s in &report.scripts {
        let rule = match s.trigger {
            ScriptTrigger::Install | ScriptTrigger::Prepare => RuleId::InstallScriptRuns,
            ScriptTrigger::OnOpen | ScriptTrigger::OnGit | ScriptTrigger::OnBuild => RuleId::AutomaticCommand,
            ScriptTrigger::BuildPackage => RuleId::BuildUsesSdkPackage,
            ScriptTrigger::Hook | ScriptTrigger::Manual => continue,
        };
        add(rule, &s.at, s.command.as_ref(), vec![s.id.clone()]);
        if let Some(fetched) = s.fetched {
            let rule = match fetched {
                FetchedRun::Downloaded => RuleId::DownloadsAndRuns,
                FetchedRun::Encoded => RuleId::RunsEncodedCommand,
            };
            add(rule, &s.at, s.command.as_ref(), vec![s.id.clone()]);
        }
    }

    for a in &report.advisories.items {
        let rule = if a.info.malicious { RuleId::MaliciousDependency } else { RuleId::VulnerableDependency };
        // One finding for the package version, citing every place it is locked.
        if let Some(first) = a.places.first() {
            add(rule, &first.at, a.detail.as_ref(), a.places.iter().map(|p| p.id.clone()).collect());
        }
    }

    for g in &report.effects {
        let acts = matches!(
            g.effect,
            Effect::ProcessSpawn
                | Effect::NetOut
                | Effect::FsWrite
                | Effect::FsDelete
                | Effect::FsChmod
                | Effect::DynamicLoad
                | Effect::CodeLoad
        );
        if !acts {
            continue;
        }
        // Outside the install path only two of these are worth a line of their own: the others
        // (network, writes, loading) are what ordinary programs are made of.
        let in_use = match g.effect {
            Effect::ProcessSpawn => Some(RuleId::RunsCommandInUse),
            Effect::FsDelete => Some(RuleId::DeletesFilesInUse),
            _ => None,
        };
        for i in &g.items {
            let rule = if i.place.lanes.contains(&Lane::Install) {
                Some(RuleId::InstallTimeEffect)
            } else {
                in_use
            };
            if let Some(rule) = rule {
                add(rule, &i.at, i.detail.as_ref(), vec![i.id.clone()]);
            }
        }
    }

    for d in &report.dependencies {
        if matches!(
            d.info.source,
            DependencySource::Git | DependencySource::Url | DependencySource::LocalPath | DependencySource::Other
        ) {
            add(RuleId::DependencyOutsideRegistry, &d.at, d.name.as_ref(), vec![d.id.clone()]);
        }
    }

    for (n, i) in chosen.iter().enumerate() {
        if !cited.contains(&n) {
            add(RuleId::CodeChosenAtRunTime, &i.at, i.detail.as_ref(), vec![i.id.clone()]);
        }
    }

    for f in &mut out {
        f.from = f.support.first().and_then(|id| origins.get(id)).cloned();
    }

    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.at.file.as_quoted().text().cmp(b.at.file.as_quoted().text()))
            .then_with(|| a.at.start_byte.cmp(&b.at.start_byte))
            .then_with(|| a.id.cmp(&b.id))
    });
    // The same fact cannot give the same finding twice.
    out.dedup_by(|a, b| a.id == b.id);
    out
}

#[cfg(test)]
mod tests {
    use super::is_test_path;

    #[test]
    fn test_files_are_recognised_by_folder_or_name() {
        for p in ["test/a.js", "src/__tests__/a.ts", "a/tests/b/c.js", "x.test.ts", "src/x.spec.mjs", "SRC\\Test\\a.js"] {
            assert!(is_test_path(p), "{p}");
        }
        for p in ["src/a.js", "contest/a.js", "src/testing.js", "test.js", "latest/a.js"] {
            assert!(!is_test_path(p), "{p}");
        }
    }
}
