//! Findings: conclusions Forge draws from facts. Every word Forge writes here is a closed enum or a
//! `&'static str`; the only target text is the `Quoted` copied from the fact a finding rests on.
//!
//! A finding cites the facts it rests on. One with nothing to cite cannot be built (`Finding::new`).

use crate::{Confidence, FactId, Quoted, Severity, Span};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Which rule made a finding. The order is the tie-break order of a findings list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleId {
    NetworkDataReachesCode,
    NetworkDataReachesCommand,
    CallsServerChosenCode,
    InstallScriptRuns,
    InstallTimeEffect,
    AutomaticCommand,
    DependencyOutsideRegistry,
    CodeChosenAtRunTime,
    RunsCommandInUse,
    DeletesFilesInUse,
    DecodedTextRuns,
    SecretsSent,
    DownloadsAndRuns,
    RunsEncodedCommand,
    MaliciousDependency,
    VulnerableDependency,
    NetworkDataReachesArgument,
    BuildUsesSdkPackage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Weakness,
    Behavior,
    SupplyChain,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NextStep {
    ReviewManually,
}

/// A public weakness class. Both parts are Forge's own text, never read from the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Reference {
    pub scheme: &'static str,
    pub id: &'static str,
}

impl RuleId {
    /// Fixed wording, always what the code *can* do, never that it does or that anything is safe.
    pub fn title(self) -> &'static str {
        match self {
            RuleId::NetworkDataReachesCode => "Network data can reach code execution",
            RuleId::NetworkDataReachesCommand => "Network data can reach a command",
            RuleId::CallsServerChosenCode => "Code can call something the server chose",
            RuleId::InstallScriptRuns => "A script can run when the package is installed",
            RuleId::NetworkDataReachesArgument => "Network data can reach an argument of a command",
            RuleId::BuildUsesSdkPackage => "A build can run steps from a named SDK package",
            RuleId::MaliciousDependency => "A dependency version is listed as malicious",
            RuleId::VulnerableDependency => "A dependency version has a known vulnerability",
            RuleId::DownloadsAndRuns => "A command that runs by itself downloads something and runs it",
            RuleId::RunsEncodedCommand => "A command that runs by itself runs stored encoded text",
            RuleId::InstallTimeEffect => {
                "Install-time code can use the network, start processes, change files or load code"
            }
            RuleId::AutomaticCommand => "A command can run without anyone asking",
            RuleId::DependencyOutsideRegistry => "A dependency can come from outside the package registry",
            RuleId::CodeChosenAtRunTime => "Code or a module can be chosen at run time",
            RuleId::RunsCommandInUse => "Code can start a program when it is used",
            RuleId::DeletesFilesInUse => "Code can delete files when it is used",
            RuleId::DecodedTextRuns => "Stored encoded text can be decoded and run",
            RuleId::SecretsSent => "The whole environment or a credential file can be sent over the network",
        }
    }

    pub fn category(self) -> Category {
        match self {
            RuleId::NetworkDataReachesCode
            | RuleId::NetworkDataReachesCommand
            | RuleId::NetworkDataReachesArgument
            | RuleId::CallsServerChosenCode => {
                Category::Weakness
            }
            RuleId::InstallTimeEffect | RuleId::RunsCommandInUse
            | RuleId::DeletesFilesInUse
            | RuleId::DecodedTextRuns
            | RuleId::SecretsSent => Category::Behavior,
            RuleId::InstallScriptRuns
            | RuleId::AutomaticCommand
            | RuleId::DependencyOutsideRegistry
            | RuleId::DownloadsAndRuns
            | RuleId::RunsEncodedCommand
            | RuleId::MaliciousDependency
            | RuleId::VulnerableDependency
            | RuleId::BuildUsesSdkPackage => {
                Category::SupplyChain
            }
            RuleId::CodeChosenAtRunTime => Category::Unresolved,
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            RuleId::NetworkDataReachesCode
            | RuleId::NetworkDataReachesCommand
            | RuleId::CallsServerChosenCode
            | RuleId::DownloadsAndRuns
            | RuleId::RunsEncodedCommand
            | RuleId::MaliciousDependency => Severity::High,
            RuleId::InstallTimeEffect
            | RuleId::AutomaticCommand
            | RuleId::DecodedTextRuns
            | RuleId::SecretsSent => Severity::Medium,
            RuleId::InstallScriptRuns
            | RuleId::DependencyOutsideRegistry
            | RuleId::CodeChosenAtRunTime
            | RuleId::RunsCommandInUse
            | RuleId::DeletesFilesInUse
            | RuleId::VulnerableDependency
            | RuleId::NetworkDataReachesArgument
            | RuleId::BuildUsesSdkPackage => Severity::Low,
        }
    }

    pub fn confidence(self) -> Confidence {
        match self {
            RuleId::CallsServerChosenCode => Confidence::Low,
            RuleId::NetworkDataReachesCode
            | RuleId::NetworkDataReachesCommand
            | RuleId::InstallTimeEffect
            | RuleId::RunsCommandInUse
            | RuleId::DeletesFilesInUse
            | RuleId::DecodedTextRuns
            | RuleId::SecretsSent
            | RuleId::DownloadsAndRuns
            | RuleId::RunsEncodedCommand
            | RuleId::NetworkDataReachesArgument => Confidence::Medium,
            RuleId::InstallScriptRuns
            | RuleId::AutomaticCommand
            | RuleId::DependencyOutsideRegistry
            | RuleId::CodeChosenAtRunTime
            | RuleId::MaliciousDependency
            | RuleId::VulnerableDependency
            | RuleId::BuildUsesSdkPackage => Confidence::High,
        }
    }

    pub fn references(self) -> Vec<Reference> {
        let cwe = |id| vec![Reference { scheme: "cwe", id }];
        match self {
            RuleId::NetworkDataReachesCode => cwe("94"),
            RuleId::NetworkDataReachesCommand => cwe("78"),
            RuleId::NetworkDataReachesArgument => cwe("88"),
            RuleId::CallsServerChosenCode | RuleId::DownloadsAndRuns => cwe("494"),
            RuleId::MaliciousDependency => cwe("506"),
            _ => Vec::new(),
        }
    }
}

/// `finding:` and 16 hex digits of the rule and the facts it rests on, so the same code gives the
/// same id from one run to the next.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct FindingId(String);

impl FindingId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: FindingId,
    pub rule: RuleId,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: &'static str,
    pub at: Span,
    /// The code or name the fact carries, when it has one. For a flow it is the source expression.
    pub detail: Option<Quoted>,
    /// For a flow: where the data came from. `at` is where it arrives.
    pub from: Option<Span>,
    /// The file is in a test folder or named as a test. It does not lower either grade.
    pub in_test: bool,
    /// The facts this rests on. Never empty.
    pub support: Vec<FactId>,
    pub references: Vec<Reference>,
    pub next: NextStep,
}

impl Finding {
    /// None when there is nothing to cite.
    pub fn new(rule: RuleId, at: Span, detail: Option<Quoted>, in_test: bool, support: Vec<FactId>) -> Option<Finding> {
        if support.is_empty() {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update([rule as u8]);
        for id in &support {
            hash.update(id.as_str().as_bytes());
            hash.update([0]);
        }
        let digest: String = hash.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect();
        Some(Finding {
            id: FindingId(format!("finding:{digest}")),
            rule,
            category: rule.category(),
            severity: rule.severity(),
            confidence: rule.confidence(),
            title: rule.title(),
            at,
            detail,
            from: None,
            in_test,
            support,
            references: rule.references(),
            next: NextStep::ReviewManually,
        })
    }
}
