use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::Deserialize;
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig};

use crate::project::{is_crates_io, rust_version, valid_name, LockedPackage, Package};
use crate::{Report, Severity};

const INDEX: &str = "https://index.crates.io";
const API: &str = "https://crates.io/api/v1/crates";
const USER_AGENT: &str = concat!(
    "cargo-release-doctor/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/faizanali2k05/cargo-release-doctor)"
);
const RESPONSE_LIMIT: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Http(u16),
    Dns,
    Timeout,
    Tls,
    Proxy,
    Connection,
    InvalidResponse,
}

pub(crate) struct Client(ureq::Agent);

impl Client {
    pub fn new(timeout: Duration) -> Self {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        Self(
            ureq::Agent::config_builder()
                .tls_config(tls)
                .timeout_global(Some(timeout))
                .https_only(true)
                .max_redirects(0)
                .http_status_as_error(false)
                .user_agent(USER_AGENT)
                .build()
                .new_agent(),
        )
    }
}

trait Registry: Sync {
    fn get(&self, url: &str) -> Result<Vec<u8>, Failure>;
}

impl Registry for Client {
    fn get(&self, url: &str) -> Result<Vec<u8>, Failure> {
        let mut response = self.0.get(url).call().map_err(classify)?;
        if !response.status().is_success() {
            return Err(Failure::Http(response.status().as_u16()));
        }
        response
            .body_mut()
            .with_config()
            .limit(RESPONSE_LIMIT)
            .read_to_vec()
            .map_err(classify)
    }
}

fn classify(error: ureq::Error) -> Failure {
    use ureq::Error;
    match error {
        Error::HostNotFound => Failure::Dns,
        Error::Timeout(_) => Failure::Timeout,
        Error::Rustls(_) | Error::Tls(_) | Error::TlsRequired => Failure::Tls,
        Error::InvalidProxyUrl | Error::ConnectProxyFailed(_) => Failure::Proxy,
        Error::Io(error) => match error.kind() {
            std::io::ErrorKind::TimedOut => Failure::Timeout,
            std::io::ErrorKind::InvalidData => Failure::Tls,
            _ => Failure::Connection,
        },
        Error::ConnectionFailed => Failure::Connection,
        Error::StatusCode(status) => Failure::Http(status),
        _ => Failure::InvalidResponse,
    }
}

pub(crate) fn is_public_web_url(value: &str) -> bool {
    parse_web_url(value, false).is_some()
}

fn parse_web_url(value: &str, strict_https: bool) -> Option<Uri> {
    if value.contains('#') {
        return None;
    }
    let uri: Uri = value.parse().ok()?;
    let authority = uri.authority()?;
    let scheme = uri.scheme_str()?;
    if authority.as_str().contains('@')
        || authority.host().is_empty()
        || !(scheme == "https" || !strict_https && scheme == "http")
    {
        return None;
    }
    Some(uri)
}

#[derive(Deserialize)]
struct IndexConfig {
    dl: String,
    #[serde(rename = "auth-required", default)]
    auth_required: bool,
}

fn probe(registry: &impl Registry, base: &str) -> Result<IndexConfig, Failure> {
    let bytes = registry.get(&format!("{}/config.json", base.trim_end_matches('/')))?;
    let config: IndexConfig =
        serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidResponse)?;
    if config.dl.is_empty() {
        return Err(Failure::InvalidResponse);
    }
    Ok(config)
}

pub(crate) fn probe_additional(registry: &Client, base: &str, report: &mut Report) {
    let base = base.strip_prefix("sparse+").unwrap_or(base);
    if !parse_web_url(base, true).is_some_and(|uri| uri.query().is_none()) {
        report.add(Severity::Error, "sparse_index_url_invalid", None,
            "The additional index must be an HTTPS sparse registry base URL.",
            Some("Pass --probe-index with an HTTPS URL without user information, query, or fragment."));
        return;
    }
    describe_probe(probe(registry, base), "Additional sparse registry", report);
}

fn describe_probe(result: Result<IndexConfig, Failure>, label: &str, report: &mut Report) -> bool {
    match result {
        Ok(config) => {
            report.add(
                Severity::Info,
                "registry_index_reachable",
                None,
                format!("{label} returned a sparse registry configuration."),
                None,
            );
            if config.auth_required {
                report.add(
                    Severity::Warning,
                    "registry_auth_required",
                    None,
                    format!("{label} advertises authenticated registry access."),
                    Some("Check the registry's Cargo credential provider and token scopes."),
                );
            }
            true
        }
        Err(failure) => {
            describe_failure(failure, label, None, report);
            false
        }
    }
}

fn describe_failure(failure: Failure, label: &str, package: Option<&str>, report: &mut Report) {
    let (code, detail, action) = match failure {
        Failure::Http(401 | 403) => ("registry_access_denied", "denied unauthenticated access.",
            "Check registry permissions, provider setup, token scope, and any proxy access policy."),
        Failure::Http(407) | Failure::Proxy => ("registry_proxy", "could not complete the proxy connection.",
            "Check proxy access, authentication, and HTTPS_PROXY settings."),
        Failure::Http(429) => ("registry_rate_limit", "rate-limited the request.",
            "Wait before retrying and avoid running multiple registry scans concurrently."),
        Failure::Http(_) => ("registry_http", "returned an unexpected HTTP status.",
            "Check the registry endpoint and service status before retrying."),
        Failure::Dns => ("registry_dns", "could not be resolved.",
            "Check DNS and whether the proxy or registry hostname resolves."),
        Failure::Timeout => ("registry_timeout", "did not respond before the deadline.",
            "Check your network or proxy, and increase --timeout if the connection is slow."),
        Failure::Tls => ("registry_tls", "failed certificate verification or TLS negotiation.",
            "Check the system clock, operating system CA trust, TLS interception, and registry certificates."),
        Failure::Connection => ("registry_connection", "could not be reached.",
            "Check network access, firewall rules, and proxy settings."),
        Failure::InvalidResponse => ("registry_response_invalid", "returned an unreadable or oversized response.",
            "Check whether the URL points to a sparse registry and whether a proxy modified the response."),
    };
    let status = match failure {
        Failure::Http(status) => format!(" (HTTP {status})"),
        _ => String::new(),
    };
    report.add(
        Severity::Inconclusive,
        code,
        package,
        format!("{label} {detail}{status}"),
        Some(action),
    );
}

#[derive(Deserialize)]
struct Release {
    name: String,
    vers: Version,
    yanked: bool,
    rust_version: Option<String>,
}

fn index_path(name: &str) -> Option<String> {
    if !valid_name(name) {
        return None;
    }
    let name = name.to_ascii_lowercase();
    Some(match name.len() {
        1 | 2 => format!("{}/{name}", name.len()),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    })
}

fn parse_releases(bytes: &[u8], name: &str) -> Result<BTreeMap<Version, Release>, Failure> {
    let text = std::str::from_utf8(bytes).map_err(|_| Failure::InvalidResponse)?;
    let mut releases = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let release: Release = serde_json::from_str(line).map_err(|_| Failure::InvalidResponse)?;
        if !release.name.eq_ignore_ascii_case(name)
            || releases.insert(release.vers.clone(), release).is_some()
        {
            return Err(Failure::InvalidResponse);
        }
    }
    if releases.is_empty() {
        return Err(Failure::InvalidResponse);
    }
    Ok(releases)
}

type Releases = Result<Option<BTreeMap<Version, Release>>, Failure>;

fn index_releases(registry: &impl Registry, name: &str) -> Releases {
    let path = index_path(name).ok_or(Failure::InvalidResponse)?;
    match registry.get(&format!("{INDEX}/{path}")) {
        Ok(bytes) => parse_releases(&bytes, name).map(Some),
        Err(Failure::Http(404)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn fetch_records<'a>(
    registry: &impl Registry,
    names: BTreeSet<&'a str>,
) -> BTreeMap<&'a str, Releases> {
    let names: Vec<_> = names.into_iter().collect();
    if names.is_empty() {
        return BTreeMap::new();
    }
    // Share the HTTP connection pool and fetch each crate index file once.
    std::thread::scope(|scope| {
        let chunk_size = names.len().div_ceil(4);
        let workers: Vec<_> = names
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|&name| (name, index_releases(registry, name)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut records = BTreeMap::new();
        for worker in workers {
            records.extend(worker.join().expect("index worker panicked"));
        }
        records
    })
}

pub(crate) fn review(
    client: &Client,
    packages: &[Package],
    locked: Option<&[LockedPackage]>,
    report: &mut Report,
) {
    review_registry(client, packages, locked, report);
}

fn review_registry(
    registry: &impl Registry,
    packages: &[Package],
    locked: Option<&[LockedPackage]>,
    report: &mut Report,
) {
    match registry.get(&format!("{API}?page=1&per_page=1")) {
        Ok(_) => report.add(
            Severity::Info,
            "registry_api_reachable",
            None,
            "The public crates.io API responded.",
            None,
        ),
        Err(failure) => describe_failure(failure, "crates.io API", None, report),
    }
    if !describe_probe(probe(registry, INDEX), "crates.io index", report) {
        return;
    }

    let mut index_names: BTreeSet<_> = packages
        .iter()
        .filter(|package| valid_name(&package.name))
        .map(|package| package.name.as_str())
        .collect();
    index_names.extend(
        packages
            .iter()
            .flat_map(|package| package.release_dependencies().map(|(name, _)| name)),
    );
    let mut versions = BTreeSet::new();
    let mut skipped = 0;
    for entry in locked.into_iter().flatten() {
        if let Some(source) = &entry.source {
            if is_crates_io(source) && valid_name(&entry.name) {
                index_names.insert(entry.name.as_str());
                versions.insert((entry.name.as_str(), &entry.version));
            } else {
                skipped += 1;
            }
        }
    }
    let records = fetch_records(registry, index_names);
    for (name, record) in &records {
        if let Err(failure) = record {
            describe_failure(*failure, "crates.io crate index", Some(name), report);
        }
    }
    for package in packages {
        if let Some(Ok(record)) = records.get(package.name.as_str()) {
            published(&package.name, &package.version, record.as_ref(), report);
        }
        let dependencies: BTreeSet<_> = package.release_dependencies().collect();
        for (name, requirement) in dependencies {
            if let (Ok(requirement), Some(Ok(entries))) =
                (VersionReq::parse(requirement), records.get(name))
            {
                if !entries.as_ref().is_some_and(|entries| {
                    entries
                        .values()
                        .any(|r| !r.yanked && requirement.matches(&r.vers))
                }) {
                    report.add(Severity::Error, "replacement_dependency_unpublished", Some(&package.name),
                        format!("The registry requirement for local or Git dependency {name} has no non-yanked crates.io release."),
                        Some("Publish the dependency first or choose a compatible published dependency version."));
                }
            }
        }
    }

    let msrv = packages
        .iter()
        .filter_map(|package| {
            rust_version(package.rust_version.as_deref()?).map(|version| (version, &package.name))
        })
        .min();
    let mut checked = 0;
    for (name, version) in &versions {
        match records.get(name) {
            Some(Ok(Some(entries))) if entries.contains_key(*version) => {
                checked += 1;
                review_locked(name, &entries[*version], msrv.as_ref().map(|(msrv, package)| (msrv, package.as_str())), report);
            }
            Some(Err(_)) => {}
            _ => report.add(Severity::Inconclusive, "locked_version_not_found", Some(name),
                format!("Locked version {version} was absent from the public index."),
                Some("Verify the lockfile source and whether Cargo uses a mirror or a source replacement.")),
        }
    }
    if locked.is_some() {
        report.add(Severity::Info, "locked_versions_checked", None,
            format!("Checked {checked} of {} distinct crates.io lockfile versions. Skipped {skipped} non-crates.io or unsupported entries.", versions.len()),
            None);
    }
}

fn published(
    name: &str,
    version: &Version,
    entries: Option<&BTreeMap<Version, Release>>,
    report: &mut Report,
) {
    if let Some(entries) = entries {
        if let Some(release) = entries.get(version) {
            let suffix = if release.yanked { " (yanked)" } else { "" };
            report.add(
                Severity::Error,
                "version_already_published",
                Some(name),
                format!("Version {version} is already published{suffix}."),
                Some("Choose a new version. Yanked releases keep their version numbers."),
            );
            return;
        }
        let latest = entries
            .values()
            .rev()
            .find(|entry| !entry.yanked && entry.vers.pre.is_empty())
            .or_else(|| entries.values().rev().find(|entry| !entry.yanked));
        if let Some(release) = latest {
            report.add(
                Severity::Info,
                "version_available",
                Some(name),
                format!(
                    "Version {version} is absent from the index. Latest non-yanked release: {}.",
                    release.vers
                ),
                None,
            );
            if version.pre.is_empty() && release.vers.pre.is_empty() && version < &release.vers {
                report.add(
                    Severity::Warning,
                    "version_below_latest",
                    Some(name),
                    format!(
                        "Stable version {version} is below the latest stable release {}.",
                        release.vers
                    ),
                    Some("Confirm this is an intentional maintenance release before publishing."),
                );
            }
        } else {
            report.add(
                Severity::Info,
                "version_available",
                Some(name),
                format!(
                    "Version {version} is absent from the index. All listed releases are yanked."
                ),
                None,
            );
        }
    } else {
        report.add(
            Severity::Info,
            "crate_not_in_index",
            Some(name),
            "The crate name has no record in the public index.",
            None,
        );
    }
}

fn review_locked(
    name: &str,
    release: &Release,
    msrv: Option<(&Version, &str)>,
    report: &mut Report,
) {
    if release.yanked {
        report.add(Severity::Warning, "locked_dependency_yanked", Some(name),
            format!("Locked version {} is yanked.", release.vers),
            Some("Review the yank and update the lockfile to a suitable published version when appropriate."));
    }
    if let Some((declared, package)) = msrv {
        if let Some(required) = release.rust_version.as_deref().and_then(rust_version) {
            if &required > declared {
                report.add(Severity::Warning, "dependency_msrv_above_package", Some(name),
                    format!("Locked version {} declares Rust {required}, above {package}'s Rust {declared}.", release.vers),
                    Some("Check whether the dependency is used on your supported targets and test the actual MSRV in CI."));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeRegistry(BTreeMap<String, Result<Vec<u8>, Failure>>);

    impl Registry for FakeRegistry {
        fn get(&self, url: &str) -> Result<Vec<u8>, Failure> {
            self.0.get(url).cloned().unwrap_or(Err(Failure::Http(404)))
        }
    }

    fn report() -> Report {
        Report {
            schema_version: 1,
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn follows_sparse_index_routes_and_filters_names() {
        for (name, path) in [
            ("A", "1/a"),
            ("ab", "2/ab"),
            ("ABC", "3/a/abc"),
            ("AB-C", "ab/-c/ab-c"),
        ] {
            assert_eq!(index_path(name).as_deref(), Some(path));
        }
        for name in ["a/b", "", "1foo", "a%2f", "a:secret", "é", &"a".repeat(65)] {
            assert!(index_path(name).is_none(), "{name}");
        }
    }

    #[test]
    fn only_accepts_http_metadata_and_https_index_urls_without_secrets() {
        assert!(parse_web_url("https://example.com:8443/base", true).is_some());
        assert!(is_public_web_url("http://example.com/docs"));
        for url in [
            "ftp://example.com",
            "http://example.com",
            "https://token@example.com",
            "https:///nohost",
            "https://example.com/#token",
            "example.com",
        ] {
            assert!(parse_web_url(url, true).is_none(), "{url}");
        }
    }

    const RELEASES: &[u8] =
        br#"{"name":"thing","vers":"1.0.0","rust_version":"1.80","yanked":false}
{"name":"thing","vers":"2.0.0","rust_version":"1.90.0","yanked":true}
{"name":"thing","vers":"2.0.1","rust_version":"1.82","yanked":false}
"#;

    #[test]
    fn flags_yanks_and_dependency_msrv_from_exact_versions() {
        let mut registry = FakeRegistry::default();
        registry.0.insert(
            format!("{INDEX}/config.json"),
            Ok(br#"{"dl":"https://example.org"}"#.to_vec()),
        );
        registry
            .0
            .insert(format!("{API}?page=1&per_page=1"), Ok(b"{}".to_vec()));
        registry
            .0
            .insert(format!("{INDEX}/th/in/thing"), Ok(RELEASES.to_vec()));
        let lock = crate::project::parse_lock(
            r#"
version = 4
[[package]]
name = "thing"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "thing"
version = "2.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "private"
version = "2.0.0"
source = "registry+https://registry.example.com/index"
"#,
        )
        .unwrap();
        let mut findings = report();
        review_registry(&registry, &[], Some(&lock), &mut findings);
        assert!(findings
            .diagnostics()
            .iter()
            .any(|d| d.code == "locked_dependency_yanked" && d.message.contains("2.0.0")));
        assert!(findings
            .diagnostics()
            .iter()
            .any(|d| d.code == "locked_versions_checked" && d.message.contains("Checked 2 of 2")));
        let releases = parse_releases(RELEASES, "thing").unwrap();
        review_locked(
            "thing",
            &releases[&Version::new(2, 0, 0)],
            Some((&Version::new(1, 85, 0), "app")),
            &mut findings,
        );
        assert!(findings
            .diagnostics()
            .iter()
            .any(|d| d.code == "dependency_msrv_above_package"));
    }

    #[test]
    fn detects_a_local_dependency_with_no_published_replacement() {
        let mut registry = FakeRegistry::default();
        registry.0.insert(
            format!("{INDEX}/config.json"),
            Ok(br#"{"dl":"https://example.org"}"#.to_vec()),
        );
        registry
            .0
            .insert(format!("{API}?page=1&per_page=1"), Ok(b"{}".to_vec()));
        registry
            .0
            .insert(format!("{INDEX}/th/in/thing"), Ok(RELEASES.to_vec()));
        let package: Package = serde_json::from_value(serde_json::json!({
            "id": "app",
            "name": "app",
            "version": "0.1.0",
            "manifest_path": "Cargo.toml",
            "keywords": [],
            "categories": [],
            "targets": [],
            "dependencies": [
                {"name": "thing", "kind": "build", "path": "thing", "req": "=2.0.0"},
                {"name": "devkit", "kind": "dev", "path": "devkit", "req": "^5"}
            ]
        }))
        .unwrap();
        let mut findings = report();
        review_registry(&registry, &[package], None, &mut findings);
        assert_eq!(findings.exit_code(), 1);
        let blocker = findings
            .diagnostics()
            .iter()
            .find(|d| d.code == "replacement_dependency_unpublished")
            .unwrap();
        assert_eq!(blocker.package.as_deref(), Some("app"));
        assert!(blocker.message.contains("thing"));
    }

    #[test]
    fn detects_a_previously_published_yanked_version() {
        let releases = parse_releases(RELEASES, "thing").unwrap();
        let mut findings = report();
        published(
            "thing",
            &Version::new(2, 0, 0),
            Some(&releases),
            &mut findings,
        );
        assert_eq!(findings.exit_code(), 1);
        assert_eq!(findings.diagnostics()[0].code, "version_already_published");
        assert!(findings.diagnostics()[0].message.contains("yanked"));
    }

    #[test]
    fn reports_new_crates_and_uses_latest_non_yanked_release() {
        let releases = parse_releases(RELEASES, "thing").unwrap();
        let mut findings = report();
        published(
            "thing",
            &Version::new(2, 1, 0),
            Some(&releases),
            &mut findings,
        );
        published("new", &Version::new(0, 1, 0), None, &mut findings);
        assert_eq!(findings.diagnostics()[0].code, "version_available");
        assert!(findings.diagnostics()[0].message.contains("2.0.1"));
        assert_eq!(findings.diagnostics()[1].code, "crate_not_in_index");
    }

    #[test]
    fn keeps_transport_and_tls_failure_details_out_of_reports() {
        for (failure, code) in [
            (Failure::Http(401), "registry_access_denied"),
            (Failure::Http(407), "registry_proxy"),
            (Failure::Http(429), "registry_rate_limit"),
            (Failure::Http(503), "registry_http"),
            (Failure::Dns, "registry_dns"),
            (Failure::Tls, "registry_tls"),
            (Failure::Timeout, "registry_timeout"),
        ] {
            let mut findings = report();
            describe_failure(failure, "registry", None, &mut findings);
            assert_eq!(findings.diagnostics()[0].code, code);
            assert_eq!(findings.exit_code(), 2);
        }
        assert_eq!(classify(ureq::Error::Tls("secret-details")), Failure::Tls);
        assert_eq!(
            classify(ureq::Error::ConnectProxyFailed("secret-details".into())),
            Failure::Proxy
        );
    }

    #[test]
    fn empty_or_malformed_sparse_entries_are_inconclusive() {
        for bytes in [b"".as_slice(), b"hello", RELEASES] {
            assert!(matches!(
                parse_releases(bytes, "another"),
                Err(Failure::InvalidResponse)
            ));
        }
    }
}
