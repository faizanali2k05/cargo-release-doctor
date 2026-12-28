#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use cargo_release_doctor::{check, Options};

fn main() -> ExitCode {
    let manifest_path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("Cargo.toml"));
    let report = check(&Options {
        offline: true,
        manifest_path,
        ..Options::default()
    });
    for finding in report.diagnostics() {
        println!("[{}] {}", finding.code, finding.message);
    }
    ExitCode::from(report.exit_code())
}
