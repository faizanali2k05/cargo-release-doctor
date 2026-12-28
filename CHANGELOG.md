# Changelog

## 0.1.0

- Check effective Cargo metadata, workspace package selection, publish
  restrictions, and dependency declarations.
- Inspect locked dependency yanks and declared Rust versions using the
  crates.io sparse index.
- Check published versions, public API and index connectivity, TLS, proxy
  failures, and credential configuration.
- Provide read-only text and JSON diagnostics with offline and optional
  sparse registry probe modes.
- Add a large-lockfile benchmark and CI for stable Rust across Linux,
  Windows and macOS, plus Rust 1.85.
