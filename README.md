# cargo-release-doctor

[![CI](https://github.com/faizanali2k05/cargo-release-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali2k05/cargo-release-doctor/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Check a Rust package before publishing to crates.io. The doctor combines
Cargo's effective workspace metadata, lockfile records, declared Rust versions,
public registry probes, and local credential configuration in one report.

## Usage

Install from the repository with `cargo install --path . --locked`.

```sh
cargo release-doctor
cargo release-doctor --manifest-path crates/example/Cargo.toml --package example
cargo release-doctor --offline --json
cargo release-doctor --probe-index https://registry.example.org/index/
```

Run from a trusted Cargo checkout. By default, the tool inspects Cargo's
default workspace members. Use `--package` to select an exact workspace
package. `--offline` disables all network requests, and `--timeout` sets
the per-request deadline in seconds. `--probe-index` checks the public
`config.json` of an additional HTTPS sparse registry. The primary release
target and published version lookup remain crates.io.

| Exit code | Meaning |
| --- | --- |
| `0` | No blocker found by the completed checks |
| `1` | At least one release blocker |
| `2` | At least one inconclusive check and zero known blockers, or invalid CLI usage |

JSON output has `schema_version` and a `diagnostics` array. Each diagnostic
includes a stable `code`, a `severity`, a `message`, and optional `package`
and `action` fields. Yanks and dependency MSRV differences are warnings
because existing lockfiles can pin yanked versions and the lockfile can contain
dependencies for several packages, tests, and targets.

## Checks

- Uses Cargo metadata to interpret package selection, workspace inheritance,
  description, SPDX licensing, README and target files, URLs, publish
  restrictions, keywords, and dependency requirements.
- Checks the crates.io sparse index for the selected release version and
  the latest non-yanked release. An existing yanked version occupies its
  version number permanently.
- Looks up locked crates.io versions, including transitives, and flags yanks
  and declared dependency MSRVs above the selected package MSRV. Reuses one
  index lookup per name.
- Checks whether local and Git dependencies with version requirements have a
  compatible non-yanked crates.io release available to consumers.
- Probes the public crates.io API and index, with separate advice for DNS,
  TLS, timeouts, proxy, HTTP authentication, rate limits, and server errors.
- Checks for Cargo credential configuration and Git worktree changes.
  Authentication diagnostics report configuration presence only. Public
  probes use verified HTTPS and the operating system trust store.

## Read-only behavior and limits

The tool runs Cargo metadata with `--locked --offline --no-deps`. It reads
configuration and lockfiles and issues public HTTPS GET requests. It leaves
source files, manifests, and lockfiles untouched. It invokes no publishing
or build commands and sends no registry tokens. It suppresses raw Cargo and
HTTP error payloads in reports.

The tool can detect a configured token or provider. Token validity, publish
scope, current crate ownership, and private registry access require separate
verification. Cargo-specific proxy or CA settings can produce results that
differ from the public probes. Git and alternate registry dependency versions
are outside the crates.io lockfile check.

MSRV findings use declared versions. Run an actual build on the minimum
Rust toolchain for the intended targets and features. Cargo remains
authoritative for artifact contents, registry rules, and final build
verification. Run `cargo package --locked` to check the generated archive.

## Library use

```rust
use cargo_release_doctor::{check, Options};

let issues = check(&Options {
    offline: true,
    ..Options::default()
});
for finding in issues.diagnostics() {
    println!("{} {}", finding.code, finding.message);
}
```

Use `cargo run --example offline -- /path/to/Cargo.toml` to run the example.

## Related tools

- `cargo package` and `cargo publish --dry-run` use Cargo's actual package
  preparation. The doctor gives a structured preflight covering local and
  registry conditions without running the target project's build scripts.
  [Cargo publishing reference](https://doc.rust-lang.org/cargo/commands/cargo-publish.html)
- `cargo-release` automates version bumps, Git release operations, and
  publication. The doctor provides smaller, read-only diagnostics to use
  before a release workflow. [cargo-release command reference](https://github.com/crate-ci/cargo-release/blob/main/docs/reference.md)
- `cargo-deny` audits dependency policy and RustSec advisories.
  The doctor covers yanked lockfile versions alongside Cargo metadata, MSRV,
  published versions, and registry access. [cargo-deny documentation](https://embarkstudios.github.io/cargo-deny/)

## Development

Minimum supported Rust is **1.85**. CI runs stable on Linux, Windows, and
macOS and tests the MSRV on Linux. The benchmark measures a local preflight
against a 5,000-entry lockfile.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo bench --locked --bench lockfile
cargo deny --locked --all-features check advisories
cargo package --locked
```

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at
your option.
