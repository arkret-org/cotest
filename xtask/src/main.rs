mod graph;
mod protocol;
use std::process::Command;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "cargo xtask check-package-graph [--json] [--manifest-path PATH]
cargo xtask check-protocol-types [--manifest-path PATH] [--show-unresolved]
cargo xtask check-contracts [ARGS]
cargo xtask audit-dependencies
cargo xtask prepare-artifacts -ManifestPath PATH -BinaryName NAME [ARGS]
cargo xtask test-native [-- COMMAND ...]";

fn run(program: &str, args: &[&str], tail: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).args(tail).status()?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1))
    }
    Ok(())
}

fn execute() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--help" | "-h"] => {
            println!("{HELP}");
            Ok(())
        }
        ["check-package-graph", tail @ ..] => graph::check(tail),
        ["check-protocol-types", tail @ ..] => protocol::check(tail),
        ["check-contracts", tail @ ..] => run(
            "python",
            &["-B", "scripts/check_native_operation_contracts.py"],
            tail,
        ),
        ["audit-dependencies"] => run(
            "python",
            &["-B", "scripts/audit_compiled_dependencies.py"],
            &[],
        ),
        ["prepare-artifacts", tail @ ..] if !tail.is_empty() => run(
            "pwsh",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "scripts/prepare-cargo-artifact.ps1",
                "-AsJson",
            ],
            tail,
        ),
        ["test-native", tail @ ..] => {
            let command = if tail.is_empty() {
                &["cargo", "test", "--locked", "-p", "cotest"][..]
            } else {
                tail
            };
            run(
                "python",
                &["-B", "scripts/run-native-rust-tests.py"],
                command,
            )
        }
        _ => Err(HELP.into()),
    }
}

fn main() {
    if let Err(error) = execute() {
        eprintln!("{error}");
        std::process::exit(2)
    }
}
