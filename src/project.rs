use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use semver::Version;
use serde::Deserialize;

use crate::{Diagnostic, Options, Report, Severity};

const CRATES_IO_SOURCES: [&str; 3] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
    "registry+https://index.crates.io/",
];

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    workspace_default_members: Vec<String>,
    workspace_root: PathBuf,
}

#[derive(Deserialize)]
pub(crate) struct Package {
    id: String,
    pub name: String,
    pub version: Version,
    pub rust_version: Option<String>,
    description: Option<String>,
    license: Option<String>,
    license_file: Option<PathBuf>,
    manifest_path: PathBuf,
    readme: Option<PathBuf>,
    repository: Option<String>,
    homepage: Option<String>,
    documentation: Option<String>,
    publish: Option<Vec<String>>,
    keywords: Vec<String>,
    categories: Vec<String>,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
    source: Option<String>,
    registry: Option<String>,
    req: String,
    path: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Target {
    src_path: PathBuf,
}

pub(crate) struct Project {
    pub workspace_root: PathBuf,
    pub directory: PathBuf,
    pub packages: Vec<Package>,
}

impl Project {
    pub fn load(options: &Options) -> Result<Self, Diagnostic> {
        let manifest = env::current_dir()
            .map(|dir| dir.join(&options.manifest_path))
            .map_err(|_| {
                failure(
                    Severity::Inconclusive,
                    "current_directory",
                    "The working directory could not be opened.",
                    "Run from an accessible checkout.",
                )
            })?;
        if !manifest.is_file() {
            return Err(failure(
                Severity::Error,
                "manifest_missing",
                "No Cargo.toml file was found at the selected path.",
                "Run from a Cargo project or set --manifest-path.",
            ));
        }
        let directory = manifest.parent().unwrap_or(Path::new(".")).to_path_buf();
        let executable = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(executable)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
                "--locked",
                "--manifest-path",
            ])
            .arg(manifest)
            .current_dir(&directory)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|_| {
                failure(
                    Severity::Inconclusive,
                    "cargo_unavailable",
                    "Cargo could not be started.",
                    "Install stable Rust with rustup and put Cargo on PATH.",
                )
            })?;
        if !output.status.success() {
            return Err(failure(Severity::Error, "cargo_metadata_failed",
                "Cargo rejected the manifest, workspace, or local Cargo configuration.",
                "Run cargo metadata --no-deps --offline --locked locally to inspect Cargo's diagnostic."));
        }
        let metadata: Metadata = serde_json::from_slice(&output.stdout).map_err(|_| {
            failure(
                Severity::Inconclusive,
                "cargo_metadata_invalid",
                "Cargo returned metadata in an unexpected format.",
                "Check cargo --version and use stable Cargo.",
            )
        })?;
        let mut packages: Vec<_> = metadata
            .packages
            .into_iter()
            .filter(|p| {
                if let Some(name) = &options.package {
                    p.name == *name && metadata.workspace_members.contains(&p.id)
                } else {
                    metadata.workspace_default_members.contains(&p.id)
                }
            })
            .collect();
        if packages.is_empty() {
            return Err(failure(
                Severity::Error,
                "package_not_selected",
                "No workspace package matches the requested selection.",
                "Select an exact workspace package name with --package.",
            ));
        }
        packages.sort_unstable_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
        Ok(Self {
            workspace_root: metadata.workspace_root,
            directory,
            packages,
        })
    }

    pub fn review(&self, report: &mut Report) {
        let rustc = installed_rustc(&self.directory);
        if rustc.is_none() {
            report.add(
                Severity::Inconclusive,
                "rustc_version_unavailable",
                None,
                "The active rustc version could not be determined.",
                Some("Run rustc --version and check the active toolchain."),
            );
        }
        for package in &self.packages {
            package.review(rustc.as_ref(), report);
        }
        match git_dirty(&self.workspace_root) {
            Some(true) => report.add(
                Severity::Warning,
                "working_tree_dirty",
                None,
                "Git reports local changes or untracked files in the workspace.",
                Some("Review git status and commit the intended release files before packaging."),
            ),
            Some(false) => report.add(
                Severity::Info,
                "working_tree_clean",
                None,
                "Git reports a clean workspace.",
                None,
            ),
            None => {}
        }
    }
}

impl Package {
    fn review(&self, rustc: Option<&Version>, report: &mut Report) {
        let package = Some(self.name.as_str());
        let dir = self.manifest_path.parent().unwrap_or(Path::new("."));
        if !valid_name(&self.name) {
            report.add(Severity::Error, "crate_name_invalid", None,
                "The package name is incompatible with crates.io naming rules.",
                Some("Use at most 64 ASCII letters, digits, dashes, or underscores, starting with a letter."));
        }
        if self
            .publish
            .as_ref()
            .is_some_and(|registries| !registries.iter().any(|r| r == "crates-io"))
        {
            report.add(
                Severity::Error,
                "publish_restricted",
                package,
                "The manifest's publish setting excludes crates.io.",
                Some("Review package.publish if this package is intended for crates.io."),
            );
        }
        if self
            .description
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            report.add(
                Severity::Error,
                "description_missing",
                package,
                "The package has no description.",
                Some("Set package.description in Cargo.toml."),
            );
        }
        let license = self
            .license
            .as_deref()
            .filter(|value| !value.trim().is_empty());
        if license.is_none() && self.license_file.is_none() {
            report.add(
                Severity::Error,
                "license_missing",
                package,
                "The package has neither a license expression nor a license file.",
                Some("Choose a license and set package.license or package.license-file."),
            );
        }
        if license.is_some_and(|value| spdx::Expression::parse(value).is_err()) {
            report.add(
                Severity::Error,
                "license_invalid",
                package,
                "The license expression could not be parsed as SPDX.",
                Some("Use SPDX license identifiers and AND, OR, or WITH as appropriate."),
            );
        }
        if self
            .license_file
            .as_ref()
            .is_some_and(|path| !dir.join(path).is_file())
        {
            report.add(
                Severity::Error,
                "license_file_missing",
                package,
                "The declared license file is missing.",
                Some("Add the file or fix package.license-file."),
            );
        }
        match &self.readme {
            Some(path) if !dir.join(path).is_file() => report.add(
                Severity::Error,
                "readme_file_missing",
                package,
                "The declared README is missing.",
                Some("Add the README or fix package.readme."),
            ),
            None => report.add(
                Severity::Warning,
                "readme_missing",
                package,
                "The package has no README.",
                Some("Add a README with installation and usage examples."),
            ),
            Some(_) => {}
        }
        if self.repository.is_none() {
            report.add(
                Severity::Warning,
                "repository_missing",
                package,
                "The package has no repository URL.",
                Some("Set package.repository to the public source repository."),
            );
        }
        for (field, value) in [
            ("repository", &self.repository),
            ("homepage", &self.homepage),
            ("documentation", &self.documentation),
        ] {
            if value
                .as_deref()
                .is_some_and(|url| !crate::registry::is_public_web_url(url))
            {
                report.add(Severity::Warning, "metadata_url_invalid", package,
                    format!("The {field} field is not a usable HTTP(S) URL."),
                    Some("Set the metadata link to a public HTTP(S) URL without embedded credentials."));
            }
        }
        if self.keywords.len() > 5 || self.keywords.iter().any(|word| !valid_keyword(word)) {
            report.add(Severity::Error, "keywords_invalid", package,
                "The keyword list exceeds crates.io limits or contains an invalid keyword.",
                Some("Use up to five ASCII keywords of at most 20 bytes, starting with a letter or digit."));
        }
        if self.categories.len() > 5 {
            report.add(
                Severity::Error,
                "categories_invalid",
                package,
                "More than five categories are declared.",
                Some("Choose at most five crates.io category slugs."),
            );
        }
        if self.targets.iter().any(|target| !target.src_path.is_file()) {
            report.add(
                Severity::Error,
                "target_source_missing",
                package,
                "At least one Cargo target source file could not be found.",
                Some("Check the declared lib, bin, example, test, bench, and build script paths."),
            );
        }
        self.review_dependencies(report);
        self.review_msrv(rustc, report);
        report.add(
            Severity::Info,
            "package_verification_pending",
            package,
            "Static packaging checks completed. Cargo has not assembled or compiled an archive.",
            Some("Run cargo package --locked for the selected package before publishing."),
        );
    }

    pub fn release_dependencies(&self) -> impl Iterator<Item = (&str, &str)> {
        self.dependencies
            .iter()
            .filter(|dep| {
                dep.kind.as_deref() != Some("dev")
                    && dep.req != "*"
                    && valid_name(&dep.name)
                    && dep.registry.as_deref().is_none_or(is_crates_io)
                    && (dep.path.is_some()
                        || dep
                            .source
                            .as_deref()
                            .is_some_and(|source| source.starts_with("git+")))
            })
            .map(|dep| (dep.name.as_str(), dep.req.as_str()))
    }

    fn review_dependencies(&self, report: &mut Report) {
        let mut reported = HashSet::new();
        for dep in self
            .dependencies
            .iter()
            .filter(|dep| dep.kind.as_deref() != Some("dev"))
        {
            if !valid_name(&dep.name) {
                continue;
            }
            if dep.req == "*" && reported.insert((&dep.name, "wildcard_dependency")) {
                report.add(Severity::Error, "wildcard_dependency", Some(&self.name),
                    format!("Dependency {} has no publishable version requirement.", dep.name),
                    Some("Set a version requirement with a non-wildcard bound and ensure that version is published."));
            }
            if dep
                .registry
                .as_deref()
                .is_some_and(|source| !is_crates_io(source))
                && reported.insert((&dep.name, "alternate_registry_dependency"))
            {
                report.add(Severity::Error, "alternate_registry_dependency", Some(&self.name),
                    format!("Dependency {} is declared against an alternate registry.", dep.name),
                    Some("Use a crates.io release of the dependency before publishing this package to crates.io."));
            }
            if dep.req != "*"
                && dep
                    .source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("git+"))
                && reported.insert((&dep.name, "git_dependency"))
            {
                report.add(Severity::Warning, "git_dependency", Some(&self.name),
                    format!("Consumers will resolve {} through the registry version requirement.", dep.name),
                    Some("Verify the published dependency version contains the code your project needs."));
            }
        }
    }

    fn review_msrv(&self, current: Option<&Version>, report: &mut Report) {
        let package = Some(self.name.as_str());
        match self.rust_version.as_deref().and_then(rust_version) {
            Some(version) if current.is_some_and(|installed| *installed < version) => {
                report.add(
                    Severity::Error,
                    "active_rust_below_msrv",
                    package,
                    format!("The active rustc is older than the declared Rust {version}."),
                    Some("Select a toolchain at or above the package rust-version."),
                );
            }
            Some(version) => report.add(
                Severity::Info,
                "declared_msrv",
                package,
                format!("The manifest declares Rust {version}."),
                None,
            ),
            None => report.add(
                Severity::Warning,
                "msrv_missing",
                package,
                "No minimum Rust version is declared.",
                Some("Set package.rust-version and test with that version in CI."),
            ),
        }
    }
}

fn installed_rustc(directory: &Path) -> Option<Version> {
    let executable = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(executable)
        .arg("--version")
        .current_dir(directory)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let version = std::str::from_utf8(&output.stdout)
        .ok()?
        .split_ascii_whitespace()
        .nth(1)?;
    output
        .status
        .success()
        .then(|| rust_version(version))
        .flatten()
}

fn git_dirty(root: &Path) -> Option<bool> {
    let output = Command::new("git")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "status",
            "--porcelain",
            "--ignore-submodules=all",
        ])
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(!output.stdout.is_empty())
}

pub(crate) fn rust_version(version: &str) -> Option<Version> {
    if version.bytes().filter(|&byte| byte == b'.').count() == 1 {
        Version::parse(&format!("{version}.0")).ok()
    } else {
        Version::parse(version).ok()
    }
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn valid_keyword(word: &str) -> bool {
    word.len() <= 20
        && word.starts_with(|c: char| c.is_ascii_alphanumeric())
        && word
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'+'))
}

pub(crate) fn is_crates_io(source: &str) -> bool {
    CRATES_IO_SOURCES.contains(&source)
        || [
            "https://github.com/rust-lang/crates.io-index",
            "https://index.crates.io/",
        ]
        .contains(&source)
}

#[derive(Debug, Deserialize)]
pub(crate) struct LockedPackage {
    pub name: String,
    pub version: Version,
    pub source: Option<String>,
}

#[derive(Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockedPackage>,
}

pub(crate) fn parse_lock(input: &str) -> Option<Vec<LockedPackage>> {
    toml::from_str::<Lockfile>(input)
        .ok()
        .map(|lock| lock.package)
}

pub(crate) fn read_lock(root: &Path, report: &mut Report) -> Option<Vec<LockedPackage>> {
    match fs::read_to_string(root.join("Cargo.lock")) {
        Ok(contents) => {
            let parsed = parse_lock(&contents);
            if parsed.is_none() {
                report.add(
                    Severity::Inconclusive,
                    "lockfile_invalid",
                    None,
                    "Cargo.lock could not be parsed.",
                    Some("Inspect Cargo.lock and regenerate it with Cargo if appropriate."),
                );
            }
            parsed
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.add(
                Severity::Warning,
                "lockfile_missing",
                None,
                "No workspace Cargo.lock was found. Locked dependency checks are unavailable.",
                Some("Generate and review a lockfile if you want to check the resolved versions."),
            );
            None
        }
        Err(_) => {
            report.add(
                Severity::Inconclusive,
                "lockfile_unreadable",
                None,
                "Cargo.lock could not be read.",
                Some("Check access to the workspace lockfile."),
            );
            None
        }
    }
}

fn failure(
    severity: Severity,
    code: &'static str,
    message: &str,
    action: &'static str,
) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        package: None,
        message: message.into(),
        action: Some(action),
    }
}
