use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use toml::Value;

use crate::{Report, Severity};

#[derive(Default)]
struct Settings {
    token: bool,
    external_provider: bool,
    unreadable: bool,
    source_replacement: bool,
    custom_tls: bool,
}

pub(crate) fn review(directory: &Path, report: &mut Report) {
    let cargo_home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .map(|path| directory.join(path))
        .or_else(|| {
            env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(|path| PathBuf::from(path).join(".cargo"))
        });
    let mut settings = Settings {
        token: env::var("CARGO_REGISTRY_TOKEN").is_ok_and(|token| !token.trim().is_empty())
            || env::var("CARGO_REGISTRIES_CRATES_IO_TOKEN")
                .is_ok_and(|token| !token.trim().is_empty()),
        external_provider: [
            "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
            "CARGO_REGISTRIES_CRATES_IO_CREDENTIAL_PROVIDER",
        ]
        .into_iter()
        .any(|key| {
            env::var(key)
                .is_ok_and(|value| value.split_whitespace().any(|word| word != "cargo:token"))
        }),
        custom_tls: [
            "CARGO_HTTP_CAINFO",
            "CARGO_HTTP_PROXY_CAINFO",
            "CARGO_HTTP_SSL_VERIFY",
        ]
        .into_iter()
        .any(|key| env::var_os(key).is_some()),
        ..Settings::default()
    };
    if let Some(home) = &cargo_home {
        settings.inspect(home, "credentials");
        settings.inspect(home, "config");
    }
    for folder in directory.ancestors().map(|parent| parent.join(".cargo")) {
        if cargo_home.as_ref() != Some(&folder) {
            settings.inspect(&folder, "config");
        }
    }

    if settings.token || settings.external_provider {
        report.add(Severity::Info, "credentials_configured", None,
            "A Cargo token or credential provider was detected. Token validity, ownership, and scopes are unverified.",
            None);
    } else if !settings.unreadable {
        report.add(Severity::Warning, "credentials_not_detected", None,
            "No crates.io token or external Cargo credential provider was detected.",
            Some("Configure a publish-scoped token through cargo login or your Cargo credential provider."));
    }
    if settings.unreadable {
        report.add(
            Severity::Inconclusive,
            "credential_config_unreadable",
            None,
            "At least one Cargo credentials or configuration file could not be read.",
            Some("Check your local Cargo config and credential-file permissions and syntax."),
        );
    }
    if settings.source_replacement {
        report.add(Severity::Warning, "cargo_source_replacement", None,
            "The Cargo configuration mentions a crates.io source replacement. This report probes the public endpoints.",
            Some("Check the configured mirror separately if Cargo cannot reach it."));
    }
    if settings.custom_tls {
        report.add(Severity::Info, "cargo_tls_override", None,
            "Cargo-specific TLS settings were detected. The public probe uses the operating system's trust store.",
            Some("Compare your Cargo CA and proxy configuration with the operating system trust settings if results differ."));
    }
}

impl Settings {
    fn inspect(&mut self, dir: &Path, base: &str) {
        // Cargo prefers the extensionless form when both files exist.
        let plain = dir.join(base);
        let contents = match fs::read_to_string(plain) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                fs::read_to_string(dir.join(format!("{base}.toml")))
            }
            result => result,
        };
        match contents {
            Ok(contents) => match toml::from_str::<Value>(&contents) {
                Ok(config) => self.apply(&config),
                Err(_) => self.unreadable = true,
            },
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => self.unreadable = true,
        }
    }

    fn apply(&mut self, config: &Value) {
        let defaults = config.get("registry");
        let crates_io = config
            .get("registries")
            .and_then(|value| value.get("crates-io"));
        for registry in [defaults, crates_io].into_iter().flatten() {
            self.token |= registry
                .get("token")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
        }
        self.external_provider |= crates_io
            .and_then(|value| value.get("credential-provider"))
            .is_some_and(external_provider);
        self.external_provider |= defaults
            .and_then(|value| value.get("global-credential-providers"))
            .and_then(Value::as_array)
            .is_some_and(|value| value.iter().any(external_provider));
        self.source_replacement |= config
            .get("source")
            .and_then(|value| value.get("crates-io"))
            .and_then(|value| value.get("replace-with"))
            .is_some();
        self.custom_tls |= config.get("http").is_some_and(|value| {
            ["ssl-verify", "ssl-ca-info", "cainfo", "proxy-cainfo"]
                .iter()
                .any(|key| value.get(*key).is_some())
        });
    }
}

fn external_provider(value: &Value) -> bool {
    let command = value.as_str().or_else(|| {
        value
            .as_array()
            .and_then(|parts| parts.first())
            .and_then(Value::as_str)
    });
    command.is_some_and(|value| !value.is_empty() && value != "cargo:token")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_token_presence_and_provider_configuration() {
        let config: Value = toml::from_str(
            r#"
            [registry]
            global-credential-providers = ["cargo:token", "cargo:token-from-stdout example"]
            [registries.crates-io]
            token = "sensitive-value"
            [source.crates-io]
            replace-with = "mirror"
            [http]
            cainfo = "/custom/trust.pem"
        "#,
        )
        .unwrap();
        let mut settings = Settings::default();
        settings.apply(&config);
        assert!(
            settings.token
                && settings.external_provider
                && settings.source_replacement
                && settings.custom_tls
        );
    }
}
