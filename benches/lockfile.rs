#![forbid(unsafe_code)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::fmt::Write;
use std::hint::black_box;
use std::time::{Duration, Instant};

use cargo_release_doctor::{check, Options};

fn main() {
    let temp = common::TempDir::new();
    std::fs::create_dir(temp.path().join("src")).unwrap();
    std::fs::write(temp.path().join("src/lib.rs"), "pub struct Example;").unwrap();
    let manifest = temp.path().join("Cargo.toml");
    std::fs::write(
        &manifest,
        r#"
[package]
name = "bench-fixture"
version = "0.1.0"
edition = "2021"
license = "MIT"
description = "Release preflight benchmark fixture"
"#,
    )
    .unwrap();

    let mut lock = String::from("version = 4\n");
    for index in 0..5_000 {
        writeln!(lock, "\n[[package]]\nname = \"bench-dep-{index}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"").unwrap();
    }
    std::fs::write(temp.path().join("Cargo.lock"), lock).unwrap();

    let options = Options {
        manifest_path: manifest,
        offline: true,
        ..Options::default()
    };
    assert_eq!(check(&options).exit_code(), 0);
    let start = Instant::now();
    let mut runs = 0;
    while start.elapsed() < Duration::from_millis(750) {
        black_box(check(black_box(&options)));
        runs += 1;
    }
    println!(
        "5,000-entry lockfile including Cargo metadata startup: {:.2} ms/run ({runs} runs)",
        start.elapsed().as_secs_f64() * 1_000.0 / f64::from(runs)
    );
}
