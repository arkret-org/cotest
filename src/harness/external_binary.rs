//! C32.8 + C33.4 — shared spawn helper for sibling-checkout binaries
//! (`coland`, `coauth`, `flagon`, `floria`, ...) used by black-box scenarios.
//!
//! The helper:
//!   1. Resolves the binary path from an explicit env var override (e.g. `COLAND_BIN`) **first**,
//!      then asks the service checkout's Cargo workspace for its target directory. Packaged tests
//!      without a service checkout can also launch a colocated binary.
//!   2. Optionally checks `required_env_vars` (e.g. `COAUTH_DATABASE_URI`) are present in the
//!      caller's env before attempting to spawn — when a required dependency env var is missing we
//!      treat the binary as unavailable (returns `Ok(None)` from `try_spawn`). This is how coauth /
//!      floria gate themselves until a DB / config is wired into the test run.
//!   3. Reserves a local port and exports it back to the caller via the configured bind env var
//!      (e.g. `FLAGON_BIND`) and / or `--bind` CLI arg if `bind_arg` is set.
//!   4. Spawns the child with `stdout` / `stderr` swallowed (Stdio::null) so cargo test output
//!      stays readable; long-form troubleshooting can re-run with the binary directly.
//!   5. Waits for `/health` (or any caller-supplied liveness path) to return 2xx, with a deadline;
//!      returns a `SpawnedExternalProcess` whose `Drop` kills the child + reaps it so tokio test
//!      threads can't leak orphans.
//!
//! `try_spawn` returns `Ok(None)` when the binary cannot be located **or**
//! when any `required_env_vars` are missing. Callers that want a hard failure
//! (e.g. when the user explicitly opted in via `--ignored`) should use
//! `spawn_required` (which folds None into a descriptive `bail!`). Callers
//! that want a soft skip path (e.g. a baseline conformance row) can early-
//! return on `None`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;

use crate::harness::{ReservedPort, reserve_port};

/// Configuration for spawning a sibling-checkout binary.
pub struct ExternalBinarySpec {
    /// Logical service name used in error messages (e.g. `"coland"`).
    pub service: &'static str,
    /// Env var that, when set, overrides the binary path
    /// (e.g. `"COLAND_BIN"`).
    pub bin_env: &'static str,
    /// Env var that controls the bind address (e.g. `"FLAGON_BIND"`).
    /// Set to `""` if the binary does not accept a bind env var (in that
    /// case `bind_arg` must be set so the helper still pins a free port).
    pub bind_env: &'static str,
    /// Optional CLI flag to pass the bind address as a positional argument
    /// (e.g. `Some("--bind")` for coland). Set to `None` if the bind is
    /// supplied solely via `bind_env`.
    pub bind_arg: Option<&'static str>,
    /// Extra environment variables to inject into the child process
    /// (e.g. `&[("COLAND_DEVELOPMENT_MODE", "true")]`).
    pub extra_env: &'static [(&'static str, &'static str)],
    /// Extra CLI args appended after `--bind <addr>` (rarely needed).
    pub extra_args: &'static [&'static str],
    /// Env vars that **must** be present in the caller's environment for the
    /// spawn to be attempted. Missing values cause `try_spawn` to return
    /// `Ok(None)` (treated identically to a missing binary). Used for gating
    /// services that need external runtime dependencies (e.g. coauth needs
    /// `COAUTH_DATABASE_URI`).
    pub required_env_vars: &'static [&'static str],
    /// Liveness probe path relative to base URL (e.g. `"/health"`).
    pub health_path: &'static str,
    /// Maximum time to wait for the liveness probe to succeed.
    pub health_timeout: Duration,
}

/// A spawned child process bound to a known base URL. Drop kills + reaps.
pub struct SpawnedExternalProcess {
    pub base_url: String,
    pub bin_path: PathBuf,
    child: Option<OwnedChild>,
    _port_reservations: Vec<ReservedPort>,
}

impl SpawnedExternalProcess {
    pub(crate) async fn wait_ready(
        &mut self,
        base: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<()> {
        let client = Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        self.wait_with_client(&client, reqwest::Url::parse(base)?.join(path)?, timeout)
            .await
    }
    pub(crate) async fn wait_with_client(
        &mut self,
        client: &Client,
        url: reqwest::Url,
        timeout: Duration,
    ) -> Result<()> {
        let child = self
            .child
            .as_deref_mut()
            .context("no running service process")?;
        probe(client, url, Some(child), timeout).await
    }
    pub(crate) fn native_process_identity(&self) -> Result<serde_json::Value> {
        let child = self
            .child
            .as_ref()
            .context("native contract requires an owned live process")?;
        Ok(serde_json::json!({
            "pid":child.id(), "origin":self.base_url,
            "executable":self.bin_path,
            "sha256":arkret_canonical::sha256_digest(std::fs::read(&self.bin_path)?),
        }))
    }

    pub fn url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }

    /// Construct a `SpawnedExternalProcess` from a pre-spawned `Child`. Used
    /// by the bootstrap helpers in `coauth_bootstrap` / `floria_bootstrap`
    /// where the bind address is not allocated by `try_spawn` but is
    /// instead baked into a generated config file.
    pub(crate) fn from_child(
        base_url: String,
        bin_path: PathBuf,
        child: Child,
        port_reservations: Vec<ReservedPort>,
    ) -> Self {
        Self {
            base_url,
            bin_path,
            child: Some(OwnedChild(child)),
            _port_reservations: port_reservations,
        }
    }

    /// Terminate and reap the owned child while retaining its durable spawn
    /// metadata and port reservations for an in-place restart.
    pub(crate) fn kill_and_wait(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            child.wait().context("wait for stopped external service")?;
        }
        Ok(())
    }

    /// Install a replacement child after [`Self::kill_and_wait`].
    pub(crate) fn replace_child(&mut self, child: Child) -> Result<()> {
        let child = OwnedChild(child);
        if self.child.is_some() {
            bail!("cannot replace a running external service child");
        }
        self.child = Some(child);
        Ok(())
    }
}

/// Reason a `try_spawn` returned `Ok(None)`. Useful for diagnostics in
/// `--ignored` opt-in tests and bridge-matrix placeholder rows.
#[derive(Debug, Clone)]
pub enum SkipReason {
    BinaryMissing { searched: String },
    MissingEnvVar { name: &'static str },
}

impl SkipReason {
    pub fn describe(&self, service: &str) -> String {
        match self {
            SkipReason::BinaryMissing { searched } => format!(
                "could not locate `{service}` binary — set `*_BIN` env or build sibling \
                 checkout (searched {searched})"
            ),
            SkipReason::MissingEnvVar { name } => {
                format!("skipping `{service}` spawn — required env var `{name}` is unset")
            }
        }
    }
}

/// Profile directories of the Cargo target tree this test binary was built
/// into, most specific first.
///
/// The running test executable lives at `<target-dir>/<profile>/deps/<name>`,
/// so walking up from `current_exe` yields the target directory Cargo actually
/// used, whether that comes from a workspace-level `build.target-dir`, a
/// `CARGO_TARGET_DIR` override, or the default `<repo>/target`. Sibling
/// services built from the same workspace land in that same profile
/// directory, which is what makes this the primary lookup.
pub fn cargo_target_profile_dirs() -> Vec<PathBuf> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    // `<profile>/deps/<test-exe>` walks up to `<profile>`; a plain
    // `<profile>/<exe>` layout is already covered by the first entry.
    if let Some(parent) = exe.parent() {
        dirs.push(parent.to_path_buf());
        if parent.file_name().is_some_and(|name| name == "deps")
            && let Some(profile) = parent.parent()
        {
            dirs.push(profile.to_path_buf());
        }
    }
    dirs
}

/// Binary file name for a spec (`<service>` plus the platform executable
/// suffix).
fn external_binary_file_name(spec: &ExternalBinarySpec) -> String {
    if cfg!(windows) {
        format!("{}.exe", spec.service)
    } else {
        spec.service.to_owned()
    }
}

/// Every path consulted by [`locate_external_binary`], in lookup order and
/// independent of whether those files exist. Used for the skip/failure text so
/// a missing binary reports the layout that was actually searched.
pub fn external_binary_candidates(spec: &ExternalBinarySpec) -> Vec<PathBuf> {
    let exe_name = external_binary_file_name(spec);
    let mut candidates = Vec::new();
    if let Some(checkout) = workspace_root().map(|root| root.join(spec.service))
        && checkout.join("Cargo.toml").is_file()
    {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        if let Ok(output) = Command::new(cargo)
            .current_dir(&checkout)
            .args(["metadata", "--no-deps", "--locked", "--format-version", "1"])
            .output()
            && output.status.success()
            && let Ok(metadata) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            && let Some(target) = metadata["target_directory"].as_str()
        {
            let profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            candidates.push(Path::new(target).join(profile).join(&exe_name));
        }
    }
    for dir in cargo_target_profile_dirs() {
        let candidate = dir.join(&exe_name);
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

/// Resolve an explicit executable, an artifact from the owning Cargo workspace,
/// or a binary packaged alongside the test.
pub fn locate_external_binary(spec: &ExternalBinarySpec) -> Option<PathBuf> {
    if let Ok(value) = std::env::var(spec.bin_env)
        && !value.trim().is_empty()
    {
        let candidate = PathBuf::from(value);
        return candidate.is_file().then_some(candidate);
    }
    external_binary_candidates(spec)
        .into_iter()
        .find(|candidate| candidate.is_file())
}

/// Render [`external_binary_candidates`] as a comma-separated list for
/// operator-facing skip and failure messages.
fn describe_external_binary_candidates(spec: &ExternalBinarySpec) -> String {
    external_binary_candidates(spec)
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Determine whether the spec is currently spawnable; if not, return a
/// machine-readable `SkipReason` so the caller can log + decide.
pub fn skip_reason(spec: &ExternalBinarySpec) -> Option<SkipReason> {
    // Invalid explicit configuration is not an optional missing prerequisite.
    // Let the following spawn report it as an error instead of skipping it.
    let Ok(environment) = child_environment(spec, &[]) else {
        return None;
    };
    let overrides = environment
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    skip_reason_with_extra_env(spec, &overrides)
}

fn database_environment(
    setting: &str,
    scoped_database: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<Vec<(String, String)>> {
    let mut environment = Vec::new();
    if let Some(value) = scoped_database {
        if value.trim().is_empty() || value.parse::<postgres::Config>().is_err() {
            bail!("invalid service database setting: {setting}");
        }
        environment.push(("DATABASE_URL".to_owned(), value.to_owned()));
    }
    environment.extend(
        extra_env
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    Ok(environment)
}

fn child_environment(
    spec: &ExternalBinarySpec,
    extra_env: &[(&str, &str)],
) -> Result<Vec<(String, String)>> {
    let prefix = spec
        .bin_env
        .strip_suffix("_BIN")
        .context("service binary setting requires a _BIN suffix")?;
    let setting = format!("{prefix}_DATABASE_URL");
    let scoped_database = match std::env::var(&setting) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("invalid service database setting: {setting}");
        }
    };
    database_environment(&setting, scoped_database.as_deref(), extra_env)
}

fn skip_reason_with_extra_env(
    spec: &ExternalBinarySpec,
    extra_env: &[(&str, &str)],
) -> Option<SkipReason> {
    for &name in spec.required_env_vars {
        // Match Command's effective child environment, including the last
        // explicit override. A supplied database needs no ambient parent value.
        let present = extra_env
            .iter()
            .rev()
            .chain(spec.extra_env.iter().rev())
            .find(|(key, _)| *key == name)
            .map(|(_, value)| !value.trim().is_empty())
            .unwrap_or_else(|| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()));
        if !present {
            return Some(SkipReason::MissingEnvVar { name });
        }
    }
    if locate_external_binary(spec).is_none() {
        let searched = format!(
            "`{}` env var or {}",
            spec.bin_env,
            describe_external_binary_candidates(spec),
        );
        return Some(SkipReason::BinaryMissing { searched });
    }
    None
}

/// Spawn the binary if locatable + dependencies satisfied, wait until
/// healthy, and return the handle. Returns `Ok(None)` when the binary cannot
/// be located OR a `required_env_vars` entry is missing.
pub async fn try_spawn(spec: &ExternalBinarySpec) -> Result<Option<SpawnedExternalProcess>> {
    try_spawn_with_extra_env(spec, &[]).await
}

/// Spawn like [`try_spawn`] while adding caller-supplied env vars on top of
/// `spec.extra_env`. Dynamic entries are applied last, so callers can override
/// a static spec value when a scenario needs per-run wiring such as a freshly
/// allocated mock service URL.
pub async fn try_spawn_with_extra_env(
    spec: &ExternalBinarySpec,
    extra_env: &[(&str, &str)],
) -> Result<Option<SpawnedExternalProcess>> {
    let environment = child_environment(spec, extra_env)?;
    let overrides = environment
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    if skip_reason_with_extra_env(spec, &overrides).is_some() {
        return Ok(None);
    }
    let bin_path = locate_external_binary(spec)
        .ok_or_else(|| anyhow!("locate_external_binary returned None after skip_reason check"))?;
    let mut port = reserve_port()?;
    let bind = format!("127.0.0.1:{}", port.port());
    let base_url = format!("http://{bind}");

    let mut command = Command::new(&bin_path);
    if !spec.bind_env.is_empty() {
        command.env(spec.bind_env, &bind);
    }
    if let Some(flag) = spec.bind_arg {
        command.arg(flag).arg(&bind);
    }
    for &arg in spec.extra_args {
        command.arg(arg);
    }
    if std::env::var_os("COTEST_EXTERNAL_BINARY_DEBUG").is_some() {
        command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }
    for &(key, value) in spec.extra_env {
        command.env(key, value);
    }
    for (key, value) in &environment {
        command.env(key, value);
    }

    port.release();
    let child = command.spawn().with_context(|| {
        format!(
            "failed to spawn `{}` binary at {}",
            spec.service,
            bin_path.display()
        )
    })?;

    // Wrap the child immediately so any early-return below kills it via Drop.
    let mut handle = SpawnedExternalProcess {
        base_url: base_url.clone(),
        bin_path,
        child: Some(OwnedChild(child)),
        _port_reservations: vec![port],
    };

    handle
        .wait_ready(&base_url, spec.health_path, spec.health_timeout)
        .await
        .with_context(|| format!("`{}` failed liveness probe", spec.service))?;

    Ok(Some(handle))
}

/// Spawn or fail loudly with an explanatory message — for `#[ignore]` tests
/// that are explicitly opted into and should not silently skip.
pub async fn spawn_required(spec: &ExternalBinarySpec) -> Result<SpawnedExternalProcess> {
    match try_spawn(spec).await? {
        Some(handle) => Ok(handle),
        None => {
            let reason = skip_reason(spec)
                .map(|r| r.describe(spec.service))
                .unwrap_or_else(|| {
                    format!(
                        "could not locate `{}` binary — set `{}=path/to/{}` or build the \
                         sibling checkout into this run's Cargo target directory (searched {})",
                        spec.service,
                        spec.bin_env,
                        spec.service,
                        describe_external_binary_candidates(spec),
                    )
                });
            Err(anyhow!(reason))
        }
    }
}

/// Own the child before the first await, including cancellation during startup.
pub(crate) struct OwnedChild(pub(crate) Child);
impl std::ops::Deref for OwnedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}
impl std::ops::DerefMut for OwnedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(crate) async fn probe(
    client: &Client,
    url: reqwest::Url,
    mut child: Option<&mut Child>,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = None;
    loop {
        if let Some(status) = child
            .as_deref_mut()
            .map(Child::try_wait)
            .transpose()?
            .flatten()
        {
            bail!("service at {url} exited during startup with {status}")
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, client.get(url.clone()).send()).await {
            Ok(Ok(response)) if response.status().is_success() => {
                if let Some(status) = child
                    .as_deref_mut()
                    .map(Child::try_wait)
                    .transpose()?
                    .flatten()
                {
                    bail!("service at {url} exited during probe with {status}")
                }
                return Ok(());
            }
            Ok(Ok(response)) => last = Some(response.status()),
            Ok(Err(_)) => {}
            Err(_) => break,
        }
        tokio::time::sleep_until(
            deadline.min(tokio::time::Instant::now() + Duration::from_millis(250)),
        )
        .await;
    }
    bail!("health probe {url} failed after {timeout:?}, last status {last:?}")
}

/// Resolve the `arkret/` workspace root by walking up from the cotest
/// crate manifest dir until a sibling layout is detected.
pub(crate) fn workspace_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR points at .../arkret/cotest at compile time.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().map(Path::to_path_buf)
}

// ── Pre-canned specs for the cross-project sibling binaries ────────────────
//
// Tests/scenarios should prefer to import these constants over rolling their
// own — they encode the bind-flag / env-var / dependency-gate conventions of
// each service in one place and keep the cross-project conventions auditable.

/// Coland (Station) executable and bind-flag conventions.
pub const COLAND_SPEC: ExternalBinarySpec = ExternalBinarySpec {
    service: "coland",
    bin_env: "COLAND_BIN",
    bind_env: "COLAND_BIND",
    bind_arg: Some("--bind"),
    extra_env: &[("COLAND_DEVELOPMENT_MODE", "true")],
    extra_args: &[],
    required_env_vars: &[],
    health_path: "/health",
    health_timeout: Duration::from_secs(20),
};

/// `flagon` (Directory Service) spec — env-driven bind plus a caller-supplied
/// Postgres DSN. `try_spawn` returns `Ok(None)` until `DATABASE_URL` is set,
/// so normal cotest runs do not need a database just to load the suite.
pub const FLAGON_SPEC: ExternalBinarySpec = ExternalBinarySpec {
    service: "flagon",
    bin_env: "FLAGON_BIN",
    bind_env: "FLAGON_BIND",
    bind_arg: None,
    extra_env: &[
        ("FLAGON_PUBLIC_BASE_URL", "http://flagon.cotest.local"),
        ("FLAGON_SERVICE_DID", "did:web:flagon.cotest.local"),
        (
            "FLAGON_SERVICE_METHOD_HISTORY_HEAD",
            "cotest-directory-history-head",
        ),
        ("FLAGON_SERVICE_VERSION_ID", "cotest-directory-version"),
        ("FLAGON_DEVELOPMENT_MODE", "true"),
        ("FLAGON_DB_POOL_MAX_SIZE", "2"),
        ("FLAGON_ADMIN_DB_POOL_MAX_SIZE", "2"),
    ],
    extra_args: &[],
    required_env_vars: &["DATABASE_URL"],
    health_path: "/health",
    health_timeout: Duration::from_secs(30),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_database_overrides_inheritance_but_preserves_explicit_child_database() {
        let scoped = "postgresql://localhost/scoped_directory";
        let explicit = "postgresql://localhost/consent_owned_directory";
        for (extra, expected) in [
            (Vec::new(), scoped),
            (vec![("DATABASE_URL", explicit)], explicit),
        ] {
            let environment =
                database_environment("FLAGON_DATABASE_URL", Some(scoped), &extra).unwrap();
            let mut command = Command::new("not-executed");
            command.env("DATABASE_URL", "postgresql://localhost/unrelated_authority");
            command.envs(environment);
            assert_eq!(
                command
                    .get_envs()
                    .find(|(key, _)| *key == "DATABASE_URL")
                    .unwrap()
                    .1,
                Some(std::ffi::OsStr::new(expected))
            );
        }
    }

    #[test]
    fn invalid_scoped_database_is_an_error_even_with_an_explicit_child_override() {
        for scoped in ["", "  ", "PRIVATE_DSN_MARKER_invalid"] {
            let error = database_environment(
                "FLAGON_DATABASE_URL",
                Some(scoped),
                &[("DATABASE_URL", "postgresql://localhost/valid_directory")],
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "invalid service database setting: FLAGON_DATABASE_URL"
            );
        }
    }

    #[test]
    fn absent_service_database_preserves_existing_child_environment() {
        assert!(
            database_environment("FLAGON_DATABASE_URL", None, &[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            database_environment(
                "FLAGON_DATABASE_URL",
                None,
                &[("DATABASE_URL", "postgresql://localhost/caller_directory")],
            )
            .unwrap(),
            [(
                "DATABASE_URL".to_owned(),
                "postgresql://localhost/caller_directory".to_owned()
            )]
        );
    }

    fn exe_name(service: &str) -> String {
        if cfg!(windows) {
            format!("{service}.exe")
        } else {
            service.to_owned()
        }
    }

    /// The profile directory is derived from the running test binary, so it
    /// tracks whatever `build.target-dir` / `CARGO_TARGET_DIR` the run used
    /// instead of assuming `<repo>/target`.
    #[test]
    fn profile_dirs_track_the_running_target_directory() {
        let exe = std::env::current_exe().expect("current_exe");
        let dirs = cargo_target_profile_dirs();
        assert!(
            !dirs.is_empty(),
            "no profile directory derived from {}",
            exe.display()
        );
        assert_eq!(dirs[0], exe.parent().expect("exe parent"));
        // Cargo puts integration/unit test binaries in `<profile>/deps`; the
        // sibling service binaries sit one level up, so that level has to be a
        // candidate too.
        if dirs[0].file_name().is_some_and(|name| name == "deps") {
            assert_eq!(
                dirs.last().expect("profile dir"),
                &dirs[0].parent().expect("profile parent").to_path_buf()
            );
        }
        for dir in &dirs {
            assert!(
                dir.is_absolute(),
                "profile directory {} is not absolute",
                dir.display()
            );
        }
    }

    #[test]
    fn checked_out_service_uses_its_configured_target_before_packaged_binaries() {
        let candidates = external_binary_candidates(&COLAND_SPEC);
        let root = workspace_root().unwrap().join("coland");
        let output = Command::new("cargo")
            .current_dir(root)
            .args(["metadata", "--no-deps", "--locked", "--format-version", "1"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let name = exe_name(COLAND_SPEC.service);
        assert_eq!(
            candidates.first(),
            Some(
                &Path::new(metadata["target_directory"].as_str().unwrap())
                    .join(profile)
                    .join(&name)
            )
        );
        for dir in cargo_target_profile_dirs() {
            assert!(candidates.contains(&dir.join(&name)));
        }
    }

    /// A missing binary has to name every path that was tried, otherwise the
    /// skip message sends the reader to a directory this layout never uses.
    #[test]
    fn skip_reason_reports_every_searched_path() {
        // Service name that no checkout builds, so resolution always fails.
        const MISSING_SPEC: ExternalBinarySpec = ExternalBinarySpec {
            service: "cotest-no-such-service",
            bin_env: "COTEST_NO_SUCH_SERVICE_BIN",
            bind_env: "",
            bind_arg: None,
            extra_env: &[],
            extra_args: &[],
            required_env_vars: &[],
            health_path: "/health",
            health_timeout: Duration::from_secs(1),
        };

        assert!(locate_external_binary(&MISSING_SPEC).is_none());
        let Some(SkipReason::BinaryMissing { searched }) = skip_reason(&MISSING_SPEC) else {
            panic!("expected a BinaryMissing skip reason");
        };
        assert!(searched.contains(MISSING_SPEC.bin_env), "{searched}");
        for candidate in external_binary_candidates(&MISSING_SPEC) {
            assert!(
                searched.contains(&candidate.display().to_string()),
                "{searched} does not mention {}",
                candidate.display()
            );
        }
    }
}
