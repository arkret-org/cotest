use anyhow::{Context as _, Result, ensure};

pub(super) const RELEASE_BLOCKING_EVENT_BEHAVIOR_ENTRYPOINT: &str =
    "ak.suite.event.release_blocking_behavior.v1";
const FIXTURE: &str = "release-blocking-event-behavior-fixture.json";

/// Execute the Spec-owned reference runner from the checkout supplying the fixtures.
pub fn run_release_blocking_event_behavior_suite() -> Result<()> {
    let fixture = super::load_fixture_value(FIXTURE)?;
    ensure!(
        fixture["runner"]["kind"] == "named_suite"
            && fixture["runner"]["entrypoint"] == RELEASE_BLOCKING_EVENT_BEHAVIOR_ENTRYPOINT,
        "release-blocking Event fixture no longer names the registered reference runner"
    );
    let path = super::fixture_path(FIXTURE).canonicalize()?;
    let spec = path
        .ancestors()
        .nth(5)
        .context("resolve the Spec checkout for the release-blocking Event fixture")?;
    ensure!(
        spec.join("tools/checks/check_release_blocking_event_behavior.py")
            .is_file(),
        "Spec checkout does not include the release-blocking Event reference runner"
    );
    let python = std::env::var_os("COTEST_PYTHON_BIN").unwrap_or_else(|| "python".into());
    let output = std::process::Command::new(python)
        .args([
            "-B",
            "-m",
            "unittest",
            "tools.checks.check_release_blocking_event_behavior",
        ])
        .current_dir(spec)
        .output()
        .context("execute the release-blocking Event reference vectors")?;
    let report = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success() && report.lines().any(|line| line.trim() == "OK"),
        "reference runner did not execute successfully: {}\n{report}",
        output.status
    );
    Ok(())
}
