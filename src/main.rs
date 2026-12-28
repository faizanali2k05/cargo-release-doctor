#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use cargo_release_doctor::{check, Options};

const USAGE: &str = "Inspect Cargo publishing readiness with read-only diagnostics.

Usage: cargo release-doctor [OPTIONS]
       cargo-release-doctor [OPTIONS]

Options:
  --manifest-path PATH  Cargo manifest to inspect [default: Cargo.toml]
  -p, --package NAME    Select a workspace package by exact name
  --offline             Skip all network requests
  --probe-index URL     Also probe an HTTPS sparse registry
  --timeout SECONDS     Request deadline, from 1 to 60 [default: 6]
  --json                Produce versioned JSON output
  -h, --help            Print help
  -V, --version         Print version

Exit status: 0 no known blockers, 1 release blockers, 2 inconclusive or usage error.
";

enum Command {
    Help,
    Version,
    Check(Options, bool),
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "release-doctor") {
        args.next();
    }
    let mut options = Options::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("-V" | "--version") => return Ok(Command::Version),
            Some("--offline") => options.offline = true,
            Some("--json") => json = true,
            Some("--manifest-path") => {
                options.manifest_path = args.next().ok_or("--manifest-path requires a path")?.into()
            }
            Some("-p" | "--package") => {
                options.package = Some(text_arg(
                    args.next(),
                    "--package requires a UTF-8 package name",
                )?)
            }
            Some("--probe-index") => {
                options.probe_index = Some(text_arg(
                    args.next(),
                    "--probe-index requires an HTTPS sparse index URL",
                )?)
            }
            Some("--timeout") => {
                let message = "--timeout requires a whole number from 1 to 60";
                let timeout = text_arg(args.next(), message)?
                    .parse()
                    .map_err(|_| message)?;
                if !(1..=60).contains(&timeout) {
                    return Err(message);
                }
                options.request_timeout = Duration::from_secs(timeout);
            }
            _ => return Err("unexpected argument (use --help for usage)"),
        }
    }
    if options.offline && options.probe_index.is_some() {
        return Err("--probe-index requires network access");
    }
    Ok(Command::Check(options, json))
}

fn text_arg(arg: Option<OsString>, message: &'static str) -> Result<String, &'static str> {
    arg.and_then(|arg| arg.into_string().ok())
        .filter(|arg| !arg.is_empty())
        .ok_or(message)
}

fn run(command: Command, mut output: impl Write) -> io::Result<ExitCode> {
    let code = match command {
        Command::Help => {
            write!(output, "{USAGE}")?;
            0
        }
        Command::Version => {
            writeln!(output, "cargo-release-doctor {}", env!("CARGO_PKG_VERSION"))?;
            0
        }
        Command::Check(options, json) => {
            let report = check(&options);
            if json {
                serde_json::to_writer_pretty(&mut output, &report)?;
                writeln!(output)?;
            } else {
                for finding in report.diagnostics() {
                    write!(output, "{:?} [{}]", finding.severity, finding.code)?;
                    if let Some(package) = &finding.package {
                        write!(output, " {package:?}")?;
                    }
                    writeln!(output, " {}", finding.message)?;
                    if let Some(action) = finding.action {
                        writeln!(output, "  {action}")?;
                    }
                }
            }
            report.exit_code()
        }
    };
    output.flush()?;
    Ok(ExitCode::from(code))
}

fn main() -> ExitCode {
    let command = match parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("cargo-release-doctor: {error}");
            return ExitCode::from(2);
        }
    };
    match run(command, io::BufWriter::new(io::stdout().lock())) {
        Ok(code) => code,
        Err(_) => {
            eprintln!("cargo-release-doctor: could not write the report");
            ExitCode::from(2)
        }
    }
}
