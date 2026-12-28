#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Read-only preflight diagnostics for publishing Rust packages.
//!
//! Inspect effective Cargo metadata, locked dependencies, toolchain declarations,
//! and public registry endpoints without running a build or sending registry credentials.
//!
//! ```
//! use cargo_release_doctor::Options;
//!
//! let options = Options { offline: true, ..Options::default() };
//! assert!(options.offline);
//! ```

mod credentials;
mod project;
mod registry;

use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;

use crate::project::{read_lock, Project};
use crate::registry::Client;

/// Inputs for a diagnostic run.
#[derive(Clone, Debug)]
pub struct Options {
    /// Workspace or package manifest. Relative paths resolve from the current directory.
    pub manifest_path: PathBuf,
    /// Select an exact workspace package name instead of Cargo's default members.
    pub package: Option<String>,
    /// Skip network requests. Local checks continue.
    pub offline: bool,
    /// Optionally probe an additional HTTPS sparse registry base URL.
    pub probe_index: Option<String>,
    /// Deadline per public HTTP request.
    pub request_timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            manifest_path: "Cargo.toml".into(),
            package: None,
            offline: false,
            probe_index: None,
            request_timeout: Duration::from_secs(6),
        }
    }
}

/// How a finding affects release readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// An observed condition blocks a typical crates.io release.
    Error,
    /// A requested check could not reach a conclusion.
    Inconclusive,
    /// Review a condition that may affect publishing or consumers.
    Warning,
    /// Successful result or contextual detail.
    Info,
}

/// A diagnostic with a stable code and human-readable remediation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Diagnostic {
    /// Machine-readable diagnostic identifier.
    pub code: &'static str,
    /// Importance of the finding.
    pub severity: Severity,
    /// Associated package or dependency name, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// What the check observed.
    pub message: String,
    /// A concrete next step when remediation is applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
}

/// Versioned, serializable diagnostic report.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    schema_version: u8,
    diagnostics: Vec<Diagnostic>,
}

impl Report {
    /// Findings in check order.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// A process status code for the findings.
    ///
    /// Returns `1` for known blockers, `2` for inconclusive checks, or `0`
    /// when the completed checks found no blocker.
    pub fn exit_code(&self) -> u8 {
        if self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            1
        } else if self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Inconclusive)
        {
            2
        } else {
            0
        }
    }

    pub(crate) fn add(
        &mut self,
        severity: Severity,
        code: &'static str,
        package: Option<&str>,
        message: impl Into<String>,
        action: Option<&'static str>,
    ) {
        self.diagnostics.push(Diagnostic {
            code,
            severity,
            package: package.map(str::to_owned),
            message: message.into(),
            action,
        });
    }
}

/// Run the requested publishing diagnostics.
///
/// Local subprocesses use read-only metadata and version queries. Network
/// requests are unauthenticated GETs over verified HTTPS. The doctor never
/// invokes a build, credential provider, or publish command.
///
/// Run against Cargo projects and configuration you trust.
pub fn check(options: &Options) -> Report {
    let mut report = Report {
        schema_version: 1,
        diagnostics: Vec::new(),
    };
    let project = match Project::load(options) {
        Ok(project) => project,
        Err(finding) => {
            report.diagnostics.push(finding);
            return report;
        }
    };

    project.review(&mut report);
    credentials::review(&project.directory, &mut report);
    let locked = read_lock(&project.workspace_root, &mut report);
    if options.offline {
        report.add(Severity::Info, "offline", None,
            "Offline mode skipped connectivity, published versions, yanks, and registry dependency MSRVs.",
            Some("Run again without --offline to complete the public registry checks."));
    } else {
        let client = Client::new(options.request_timeout);
        registry::review(&client, &project.packages, locked.as_deref(), &mut report);
        if let Some(url) = &options.probe_index {
            registry::probe_additional(&client, url, &mut report);
        }
    }
    report
}
