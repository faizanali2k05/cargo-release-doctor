#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const PACKAGE: &str = r#"
[package]
name = "doctor-fixture"
version = "1.2.3"
edition = "2021"
rust-version = "1.85"
description = "A valid test crate"
license = "MIT OR Apache-2.0"
repository = "https://example.com/repo"
keywords = ["rust", "metadata"]
"#;

fn crate_at(dir: &Path, manifest: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn demo() -> bool { true }\n").unwrap();
    fs::write(dir.join("README.md"), "# Doctor fixture\n").unwrap();
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-release-doctor"));
    command
        .env_remove("CARGO_REGISTRY_TOKEN")
        .env_remove("CARGO_REGISTRIES_CRATES_IO_TOKEN");
    command
}

fn report(output: &Output) -> Value {
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn has(report: &Value, code: &str) -> bool {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == code)
}

#[test]
fn offline_checks_leave_manifest_lock_and_sources_unchanged() {
    let temp = common::TempDir::new();
    crate_at(temp.path(), PACKAGE);
    let original = r#"version = 4

[[package]]
name = "doctor-fixture"
version = "1.2.3"
"#;
    fs::write(temp.path().join("Cargo.lock"), original).unwrap();
    let output = cli()
        .current_dir(temp.path())
        .args(["release-doctor", "--offline", "--json"])
        .env("CARGO_HOME", temp.path().join("nonexistent-home"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json = report(&output);
    assert_eq!(json["schema_version"], 1);
    assert!(has(&json, "declared_msrv"));
    assert!(has(&json, "offline"));
    assert!(has(&json, "package_verification_pending"));
    assert_eq!(
        fs::read_to_string(temp.path().join("Cargo.toml")).unwrap(),
        PACKAGE
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("Cargo.lock")).unwrap(),
        original
    );
    assert!(!temp.path().join("target").exists());
}

#[test]
fn flags_release_blockers_in_metadata() {
    let temp = common::TempDir::new();
    let manifest = PACKAGE
        .replace("description = \"A valid test crate\"\n", "")
        .replace(
            "license = \"MIT OR Apache-2.0\"",
            "license = \"Not-A-License\"\npublish = false",
        );
    crate_at(temp.path(), &manifest);
    let output = cli()
        .args(["--offline", "--json", "--manifest-path"])
        .arg(temp.path().join("Cargo.toml"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let json = report(&output);
    for code in [
        "description_missing",
        "publish_restricted",
        "license_invalid",
        "lockfile_missing",
    ] {
        assert!(has(&json, code), "{code}: {json}");
    }
    assert!(!temp.path().join("Cargo.lock").exists());
}

#[test]
fn respects_inherited_workspace_metadata_and_selects_a_package() {
    let temp = common::TempDir::new();
    fs::write(
        temp.path().join("Cargo.toml"),
        r#"
[workspace]
members = ["a", "b"]
resolver = "2"
[workspace.package]
description = "Inherited description"
license = "MIT"
rust-version = "1.85"
version = "1.0.0"
"#,
    )
    .unwrap();
    for name in ["a", "b"] {
        crate_at(
            &temp.path().join(name),
            &format!(
                r#"
[package]
name = "{name}"
edition = "2021"
description.workspace = true
license.workspace = true
rust-version.workspace = true
version.workspace = true
"#
            ),
        );
    }
    let output = cli()
        .current_dir(temp.path())
        .args(["--offline", "--json", "-p", "b"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json = report(&output);
    assert!(!has(&json, "description_missing"));
    assert!(json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["package"] == "b"));
    assert!(json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["package"] != "a"));

    let output = cli()
        .current_dir(temp.path())
        .args(["--offline", "--json", "-p", "unknown"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(has(&report(&output), "package_not_selected"));
}

#[test]
fn reports_tokens_and_configuration_without_exposing_secrets() {
    let temp = common::TempDir::new();
    crate_at(temp.path(), PACKAGE);
    let cargo_home = temp.path().join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    fs::write(
        cargo_home.join("credentials.toml"),
        "[registry]\ntoken = \"release-test-canary-file\"\n",
    )
    .unwrap();
    for with_env in [false, true] {
        let mut command = cli();
        command
            .current_dir(temp.path())
            .env("CARGO_HOME", &cargo_home)
            .args(["--offline", "--json"]);
        if with_env {
            command.env("CARGO_REGISTRY_TOKEN", "release-test-canary-env");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(has(&report(&output), "credentials_configured"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("release-test-canary"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("release-test-canary"));
    }
}

#[test]
fn malformed_manifest_does_not_echo_subprocess_diagnostics() {
    let temp = common::TempDir::new();
    crate_at(temp.path(), "release-test-canary-manifest = [");
    let output = cli()
        .current_dir(temp.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("release-test-canary-manifest"));
    assert!(has(&report(&output), "cargo_metadata_failed"));
}

#[test]
fn detects_unversioned_path_dependencies_without_resolving_them() {
    let temp = common::TempDir::new();
    crate_at(
        &temp.path().join("dep"),
        &PACKAGE.replace("doctor-fixture", "example-dep"),
    );
    crate_at(
        temp.path(),
        &format!("{PACKAGE}\n[dependencies]\nexample-dep = {{path = \"dep\"}}\n"),
    );
    let output = cli()
        .current_dir(temp.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(has(&report(&output), "wildcard_dependency"));
    assert!(!temp.path().join("Cargo.lock").exists());
}

#[test]
fn handles_usage_failures_without_echoing_arguments() {
    let output = cli().arg("release-doctor").arg("--help").output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("cargo release-doctor"));
    for args in [
        vec!["--timeout", "0"],
        vec!["--offline", "--probe-index", "https://example.com"],
        vec!["release-test-canary-argument"],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("release-test-canary-argument"));
    }
}
