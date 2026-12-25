//! Live Tier 0 Core Interop integration harness driving `arkret-reference-validator`
//! against real local `Coland` + `Coauth` processes with canonical RFC 9449 DPoP grants.
//!
//! All session inputs, raw transcripts, single-implementation reports, and signed
//! `core-interop-evidence.json` artifacts are written strictly under
//! `cotest/artifacts/0742/<run-id>/`.

#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use arkret_canonical::{ed25519_pubkey_to_did_key_multibase, sha256_digest};
use arkret_wire::AccountId;
use cotest::harness::deployment::{
    ActualAgentDeployment, actual_agent_deployment, additional_controller,
};
use cotest::harness::{ClientSession, TestActorClient};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use serial_test::serial;

const SECOND_ACTOR_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000007422";

fn cotest_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn workspace_root() -> PathBuf {
    cotest_root()
        .parent()
        .expect("cotest resides under arkret-org workspace")
        .to_path_buf()
}

fn query_cargo_target_dir(manifest_path: &Path) -> Result<PathBuf> {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--manifest-path",
            &manifest_path.to_string_lossy(),
            "--format-version",
            "1",
            "--no-deps",
        ])
        .output()
        .with_context(|| format!("execute cargo metadata for {}", manifest_path.display()))?;
    ensure!(
        output.status.success(),
        "cargo metadata failed for {}: {}",
        manifest_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout)?;
    let target = doc
        .get("target_directory")
        .and_then(Value::as_str)
        .context("cargo metadata omitted target_directory")?;
    let path = PathBuf::from(target);
    if cfg!(windows) {
        let rendered = path.to_string_lossy().to_ascii_uppercase();
        ensure!(
            rendered.starts_with("D:") || rendered.starts_with("\\\\?\\D:"),
            "Windows D-drive cache constraint violated: target_directory is {}",
            path.display()
        );
    }
    Ok(path)
}

fn ensure_reference_validator_binary(sdk_manifest: &Path, run_dir: &Path) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("ARKRET_REFERENCE_VALIDATOR_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
    }
    let target_dir = query_cargo_target_dir(sdk_manifest)?;
    let exe_name = if cfg!(windows) {
        "arkret-reference-validator.exe"
    } else {
        "arkret-reference-validator"
    };
    let bin_path = target_dir.join("debug").join(exe_name);
    if !bin_path.is_file() {
        let output = Command::new("cargo")
            .env("CARGO_INCREMENTAL", "0")
            .args([
                "build",
                "--manifest-path",
                &sdk_manifest.to_string_lossy(),
                "-p",
                "arkret-reference-validator",
                "--bin",
                "arkret-reference-validator",
                "-j",
                "4",
            ])
            .output()
            .context("compile arkret-reference-validator binary")?;
        let log_text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::write(run_dir.join("build-validator.log"), log_text)?;
        ensure!(
            output.status.success(),
            "building arkret-reference-validator failed; see {}",
            run_dir.join("build-validator.log").display()
        );
    }
    ensure!(
        bin_path.is_file(),
        "arkret-reference-validator binary missing at {}",
        bin_path.display()
    );
    Ok(bin_path)
}

fn resolve_arkret_git_sha(arkret_root: &Path) -> Result<String> {
    let output = Command::new("git")
        .args(["-C", &arkret_root.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .context("query arkret Git HEAD SHA")?;
    ensure!(
        output.status.success(),
        "git rev-parse HEAD failed in {}",
        arkret_root.display()
    );
    let sha = String::from_utf8(output.stdout)?
        .trim()
        .to_ascii_lowercase();
    ensure!(sha.len() == 40, "unexpected Git SHA '{sha}'");
    Ok(sha)
}

fn serialize_dpop_actor_entry(
    client: &TestActorClient,
    station_id: &arkret_wire::DidCoreId,
) -> Result<Value> {
    let principal = client
        .principal
        .as_ref()
        .context("canonical client must carry ProvisionedTestPrincipal")?;
    let (grant, dpop_signing_key) = match client.session() {
        ClientSession::Canonical { grant, signing_key } => (grant.clone(), signing_key.clone()),
        ClientSession::DevBearer(_) => {
            bail!("Tier 0 Core Interop requires a canonical RFC 9449 DPoP session, got DevBearer")
        }
    };
    let account_id = AccountId::new(principal.core_id.clone(), station_id.clone());
    let verification_method = format!("{}#{}", principal.did, principal.device_id);
    Ok(json!({
        "account_id": account_id,
        "actor_did": principal.did.as_str(),
        "device_id": principal.device_id.as_str(),
        "verification_method": verification_method,
        "dpop_access_token": grant,
        "dpop_signing_seed_hex": hex::encode(dpop_signing_key.to_bytes()),
        "event_signing_seed_hex": hex::encode(principal.device_signing_key.to_bytes()),
    }))
}

fn live_services_required() -> bool {
    std::env::var("COTEST_REQUIRE_LIVE_SERVICES")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
}

async fn try_boot_live_deployment(label: &str) -> Result<Option<ActualAgentDeployment>> {
    match actual_agent_deployment(label).await {
        Ok(dep) => Ok(Some(dep)),
        Err(err) => {
            if live_services_required() {
                Err(err)
            } else {
                eprintln!(
                    "[{label}] skipping live Tier 0 interop execution because local PostgreSQL/Coland/Coauth deployment is unavailable: {err:#}"
                );
                Ok(None)
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn tier_0_core_interop_runner_executes_five_suites_and_verifies_signed_evidence() -> Result<()>
{
    let ws_root = workspace_root();
    let sdk_manifest = ws_root.join("arkret-rust-sdk").join("Cargo.toml");
    let arkret_root = ws_root.join("arkret");
    let spec_artifacts = arkret_root.join("spec").join("v1").join("artifacts");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let run_id = format!("live-{nanos}");
    let run_dir = cotest_root().join("artifacts").join("0742").join(&run_id);
    let transcript_dir = run_dir.join("transcripts");
    std::fs::create_dir_all(&transcript_dir)?;

    let Some(deployment) = try_boot_live_deployment("core-interop-runner-0742").await? else {
        return Ok(());
    };

    let bob = additional_controller(&deployment, "bob", SECOND_ACTOR_DEVICE)
        .await
        .context("provision second canonical DPoP account bob")?;

    let station_id = deployment.station.service_id().clone();
    let session_doc = json!({
        "primary_actor": serialize_dpop_actor_entry(&deployment.controller, &station_id)?,
        "secondary_actor": serialize_dpop_actor_entry(&bob, &station_id)?,
        "trust_domain": deployment.station.trust_domain().as_str(),
    });
    let session_file = run_dir.join("dpop-session.json");
    std::fs::write(&session_file, serde_json::to_vec_pretty(&session_doc)?)?;

    let validator_bin = ensure_reference_validator_binary(&sdk_manifest, &run_dir)?;
    let runner_digest = sha256_digest(&std::fs::read(&validator_bin)?);
    let coland_digest = sha256_digest(
        format!(
            "coland-live:{}:{}",
            deployment.station.service_id(),
            deployment.station.base_url()
        )
        .as_bytes(),
    );
    let spec_rev = resolve_arkret_git_sha(&arkret_root)?;
    let coland_report_path = run_dir.join("coland-tier0-report.json");

    let mut run_cmd = Command::new(&validator_bin);
    run_cmd.args([
        "run-core-interop",
        "--station-url",
        deployment.station.base_url().as_str(),
        "--spec-artifacts",
        &spec_artifacts.to_string_lossy(),
        "--implementation-id",
        "coland",
        "--implementation-version",
        env!("CARGO_PKG_VERSION"),
        "--artifact-digest",
        &coland_digest,
        "--specification-revision",
        &spec_rev,
        "--dpop-session-file",
        &session_file.to_string_lossy(),
        "--transcript-dir",
        &transcript_dir.to_string_lossy(),
        "--output",
        &coland_report_path.to_string_lossy(),
    ]);
    if let Ok(ca_pem) = std::env::var("COTEST_RUN_SCOPED_CA_PEM")
        && Path::new(&ca_pem).is_file()
    {
        run_cmd.args(["--tls-ca-pem", &ca_pem]);
    }
    if matches!(
        deployment.station.base_url().host_str(),
        Some("127.0.0.1" | "localhost")
    ) {
        run_cmd.arg("--allow-insecure-localhost");
    }

    let run_out = run_cmd
        .output()
        .context("execute arkret-reference-validator run-core-interop")?;
    std::fs::write(
        run_dir.join("run-core-interop.log"),
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        ),
    )?;
    ensure!(
        run_out.status.success(),
        "arkret-reference-validator run-core-interop reported failure; see {}",
        run_dir.join("run-core-interop.log").display()
    );

    let report_doc: Value = serde_json::from_slice(&std::fs::read(&coland_report_path)?)?;
    ensure!(
        report_doc.get("runner_result").and_then(Value::as_str) == Some("pass"),
        "expected runner_result == 'pass', got: {report_doc}"
    );
    let passed_suites: Vec<&str> = report_doc
        .get("passed_suites")
        .and_then(Value::as_array)
        .context("missing passed_suites")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for required in [
        "core_event_store",
        "sync",
        "state",
        "capability",
        "security_negative",
    ] {
        ensure!(
            passed_suites.contains(&required),
            "missing required Tier 0 suite '{required}' in passed_suites={passed_suites:?}"
        );
    }

    // Exercise merge-evidence + Ed25519 signing + verify-evidence using a distinct
    // synthetic peer report alongside the live Coland report to validate the full
    // signed core-interop-evidence.json contract end to end.
    let mut peer_doc = report_doc.clone();
    if let Some(obj) = peer_doc.as_object_mut() {
        obj.insert(
            "implementation_id".to_owned(),
            Value::String("reference-peer-harness".to_owned()),
        );
        obj.insert(
            "artifact_digest".to_owned(),
            Value::String(sha256_digest(b"reference-peer-harness-binary-v1")),
        );
    }
    let peer_report_path = run_dir.join("peer-tier0-report.json");
    std::fs::write(&peer_report_path, serde_json::to_vec_pretty(&peer_doc)?)?;

    let issuer_seed = [0x6d_u8; 32];
    let issuer_key = SigningKey::from_bytes(&issuer_seed);
    let issuer_mb = ed25519_pubkey_to_did_key_multibase(&issuer_key.verifying_key().to_bytes());
    let issuer_did = format!("ak:did_core:key:{issuer_mb}");
    let issuer_vm = format!("did:key:{issuer_mb}#{issuer_mb}");
    let key_file = run_dir.join("evidence-issuer.seed");
    std::fs::write(&key_file, hex::encode(issuer_seed))?;

    let evidence_path = run_dir.join("core-interop-evidence.json");
    let merge_out = Command::new(&validator_bin)
        .args([
            "merge-evidence",
            "--spec-artifacts",
            &spec_artifacts.to_string_lossy(),
            "--specification-revision",
            &spec_rev,
            "--runner-artifact-digest",
            &runner_digest,
            "--signing-key-file",
            &key_file.to_string_lossy(),
            "--issuer-did",
            &issuer_did,
            "--verification-method",
            &issuer_vm,
            "--output",
            &evidence_path.to_string_lossy(),
            &coland_report_path.to_string_lossy(),
            &peer_report_path.to_string_lossy(),
        ])
        .output()
        .context("execute merge-evidence")?;
    ensure!(
        merge_out.status.success(),
        "merge-evidence failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );

    let verify_out = Command::new(&validator_bin)
        .args([
            "verify-evidence",
            "--spec-artifacts",
            &spec_artifacts.to_string_lossy(),
            "--require-signature",
            &evidence_path.to_string_lossy(),
        ])
        .output()
        .context("execute verify-evidence")?;
    ensure!(
        verify_out.status.success(),
        "verify-evidence failed: {}\n{}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    Ok(())
}
