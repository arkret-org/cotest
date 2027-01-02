//! Production Station and issuer processes. The independent producer has no
//! access to their configuration, databases, assertion keys or login sessions.
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

use arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload;
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextServiceVisibility, PlaintextVisibleService,
};
use salvo::conn::rustls::{Keycert, RustlsConfig};
use salvo::conn::{Listener, TcpListener};
use salvo::prelude::{Router, Server};

use super::*;
use crate::harness::deployment::actual_agent_deployment_configured;
use crate::scenarios::peer_semantic_union_live::realm_business_footprint;

#[derive(Clone)]
struct Document(Value);
#[salvo::handler]
impl Document {
    async fn handle(&self, res: &mut salvo::Response) {
        res.render(salvo::prelude::Json(self.0.clone()));
    }
}

mod desktop;
mod governor;
use desktop::*;
use governor::*;

async fn committed_upload(
    database: &str,
    start: &CommittedEventFullView,
    reference: &str,
) -> Result<Value> {
    let db_check = database.to_owned();
    let blob = reference.to_owned();
    let id = start.event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut pg=postgres::Client::connect(&db_check,postgres::NoTls)?;
        let row=pg.query_one("SELECT count(*),bool_and(u.charged_bytes=u.size_bytes AND u.size_bytes=octet_length(b.capture_bytes) AND b.id='ak:blob:'||rtrim(translate(encode('\\x01'::bytea||sha256(b.capture_bytes),'base64'),'+/'||E'\\n','-_'),'=') AND u.blob_ref=$2) FROM capture_blob_commits u JOIN blobs b ON b.id=u.blob_ref WHERE u.start_event_id=$1", &[&id,&blob])?;
        ensure!(row.get::<_,i64>(0)==1 && row.get::<_,bool>(1));
        let row = pg.query_one("SELECT to_jsonb(u)::text, b.capture_bytes FROM capture_blob_commits u JOIN blobs b ON b.id=u.blob_ref WHERE u.start_event_id=$1", &[&id])?;
        Ok(json!({"commit": serde_json::from_str::<serde_json::Value>(row.get(0))?,
                  "ciphertext": arkret_canonical::base64url_encode(row.get::<_, &[u8]>(1))}))
    }).await?
}

fn require_frozen_stop(
    snapshot: &arkret_wire::RealmStateSnapshot,
    start: &CommittedEventFullView,
    stop: &CommittedEventFullView,
    state: CurrentSelector,
    artifact: CurrentSelector,
) -> Result<()> {
    snapshot.validate_coverage()?;
    ensure!(
        arkret_canonical::Timestamp::now()
            < stop.commit.committed_at + jiff::SignedDuration::from_secs(120)
    );
    for selector in [&state, &artifact] {
        let mut matching = snapshot.current_state_entries.iter().filter_map(|row| {
            let CurrentState::Value {
                selector: s,
                revision,
                value,
                ..
            } = row;
            (selector == s).then_some((revision, value))
        });
        let (revision, value) = matching.next().context("missing frozen recording axis")?;
        ensure!(matching.next().is_none());
        if selector == &state {
            ensure!(revision.commit_id == stop.commit.commit_id && value == "stopped");
        } else {
            ensure!(
                revision.commit_id == start.commit.commit_id
                    && value["status"] == "pending"
                    && value["details"]["recording_start_event_id"] == json!(start.event.event_id)
            );
        }
    }
    Ok(())
}

fn verify_worker_timeout(
    child: &mut std::process::Child,
    outbox: &std::path::Path,
    intent: Option<&str>,
) -> Result<()> {
    ensure!(
        child
            .try_wait()?
            .is_some_and(|status| status.code() == Some(124)),
        "Cadra worker did not exit at its control deadline"
    );
    let digest = intent.context("missing timeout intent")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(outbox.join(format!("{digest}.intent")))?;
    file.try_lock()
        .context("Cadra intent remained locked after timeout")?;
    eprintln!("Expired Cadra worker reaped and intent lock reacquired");
    Ok(())
}

fn decode_x25519_multikey_multibase(multibase: &str) -> Result<[u8; 32]> {
    let bytes = arkret_canonical::decode_multibase_base58btc(multibase)
        .map_err(|err| anyhow::anyhow!("invalid X25519 multibase: {err}"))?;
    ensure!(
        bytes.len() == 34 && bytes[..2] == [0xec, 0x01],
        "expected X25519 Multikey multicodec (0xec 0x01)"
    );
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bytes[2..]);
    arkret_crypto::hpke::validate_x25519_recipient_key(&key)?;
    Ok(key)
}

pub async fn run() -> Result<()> {
    crate::harness::heap_future(|| run_owned(None)).await
}

pub(crate) async fn upload_contract() -> Result<serde_json::Value> {
    let mut proof = serde_json::Value::Null;
    crate::harness::heap_future(|| run_owned(Some(&mut proof))).await?;
    ensure!(!proof.is_null(), "missing independent Cadra exchange");
    Ok(proof)
}

async fn run_owned(mut proof: Option<&mut serde_json::Value>) -> Result<()> {
    let binary = std::env::var_os("CADRA_TEST_BINARY").context("Cadra test executable required")?;
    let phase = if proof.is_some() {
        "after".to_owned()
    } else {
        std::env::var("COTEST_CAPTURE_PHASE").unwrap_or_else(|_| "publish".to_owned())
    };
    ensure!(matches!(
        phase.as_str(),
        "transcript"
            | "publish"
            | "resume"
            | "resume-denied"
            | "after"
            | "during"
            | "late"
            | "denied"
            | "receipt-timeout"
            | "full"
            | "lease"
            | "rekey"
            | "track-loss"
    ));
    let transcript = phase == "transcript";
    let capture_ms: usize = match phase.as_str() {
        // A one-second recording uses the regular 100 ms cadence. A short
        // 10 ms probe can overflow while waiting for a real Station snapshot.
        "publish" | "resume" | "resume-denied" => 1000,
        "transcript" => 4000,
        // Interrupt a long segment at the first nonzero sample. This keeps the
        // regular 100 ms frame cadence during the live revocation transaction.
        "full" | "track-loss" | "lease" | "rekey" => 30000,
        _ => 250,
    };
    let capture_samples = capture_ms * 48;
    let speech = if transcript {
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "scripts/cadra-speech.ps1",
            ])
            .output()?;
        ensure!(
            output.status.success() && !output.stdout.is_empty() && output.stdout.len() <= 192000
        );
        let mut pcm = output.stdout;
        pcm.resize(192000, 0);
        Some(arkret_canonical::base64url_encode(pcm))
    } else {
        None
    };
    let workspace_login =
        phase == "publish" && std::env::var_os("COTEST_WORKSPACE_LOGIN").is_some();
    let private = tempfile::tempdir_in(std::env::var("COTEST_ARTIFACT_DIR")?)?;
    let inbox = private.path().join("inbox");
    std::fs::create_dir(&inbox)?;
    let governor_policy = private.path().join("governor.json");
    let host_policy = private.path().join("host.json");
    let lease_dir = private.path().canonicalize()?.join("issuer");
    std::fs::create_dir(&lease_dir)?;
    let live_key = uuid::Uuid::new_v4().simple().to_string();
    let live_secret = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let mut station_options = vec![
        (
            "COLAND_CAPTURE_HOST_POLICY".into(),
            governor_policy.to_string_lossy().into_owned(),
        ),
        (
            "COLAND_OAUTH_CLIENT_ID".into(),
            "01GFWR28C4KNE04WG3HKXB7C9R".into(),
        ),
        ("COLAND_LIVEKIT_API_KEY".into(), live_key.clone()),
        ("COLAND_LIVEKIT_API_SECRET".into(), live_secret.clone()),
        (
            "COLAND_CAPTURE_LEASE_INBOX".into(),
            lease_dir.to_string_lossy().into_owned(),
        ),
        ("COLAND_CAPTURE_BLOB_UPLOAD".into(), "true".into()),
        (
            "COLAND_DID_RESOLVER_ALLOW_METHODS".into(),
            "webvh,web".into(),
        ),
    ];
    let offset =
        std::env::var("COTEST_CADRA_STATION_OFFSET_MS").map_or(Ok(0_i64), |v| v.parse())?;
    if offset != 0 {
        ensure!(
            offset.unsigned_abs() <= 4000,
            "outside the signed upload probe margin"
        );
        station_options.extend([
            (
                "COLAND_CONFORMANCE_UTC_OFFSET_MS".to_owned(),
                offset.to_string(),
            ),
            ("COLAND_ISSUER_RATE_ERROR_PPM".to_owned(), "100".to_owned()),
            ("COLAND_ISSUER_SAMPLE_ERROR_MS".to_owned(), "2".to_owned()),
        ]);
    }
    let mut deployment =
        actual_agent_deployment_configured("cadra-upload", false, None, &station_options)
            .await
            .context("issuer and Station onboarding")?;
    let station = &deployment.station;
    let description: arkret_models_discovery::ServiceDescribe = station
        .http()
        .get(station.url("/_arkret/describe?service_kind=station"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        description.supports_operation_binding(
            arkret_wire::ServiceOperationId::EdgeCaptureBlobCommandUploadV1,
            arkret_wire::BindingKind::HttpJson
        ),
        "capture upload capability missing"
    );
    let member = Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let realm: RealmId = create_realm_with_join_rule(
        &member.client,
        "Independent capture transport",
        "closed",
        &[station],
    )
    .await?
    .parse()?;
    eprintln!("Station capture enabled, issuer login and closed realm accepted");
    let host = ArkretServer::spawn_with_env(
        "capture-host",
        &[
            ("COLAND_DID_RESOLVER_ALLOW_METHODS", "webvh,web"),
            ("COLAND_CAPTURE_HOST_POLICY", host_policy.to_str().unwrap()),
            ("COLAND_CAPTURE_HOST_INBOX", inbox.to_str().unwrap()),
            (
                "COLAND_FEDERATION_PEERS",
                station.base_url().as_str().trim_end_matches('/'),
            ),
        ],
    )
    .await?;
    // Ready travels from the host to the governor. Both Stations must be
    // able to verify the other service before applying capture assignment.
    deployment
        .station
        .restart_with_federation_peers(&[host.base_url().as_str().trim_end_matches('/').to_owned()])
        .await?;
    let station = &deployment.station;
    let (cert, tls_key) = station.native_test_tls_identity_paths()?;
    let mut port = crate::harness::reserve_port()?;
    let address = format!("127.0.0.1:{}", port.port());
    let did = arkret_wire::Did::new(format!("did:web:127.0.0.1%3A{}", port.port()))?;
    let source = arkret_wire::project_did_to_core_id(&did)?;
    ensure!(&source != station.service_id());
    port.release();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let acceptor = TcpListener::new(address.clone())
        .rustls(RustlsConfig::new(
            Keycert::new()
                .cert_from_path(cert)?
                .key_from_path(tls_key)?,
        ))
        .try_bind()
        .await?;
    let during = phase == "during";
    let desktop = cfg!(windows)
        && matches!(phase.as_str(), "publish" | "resume")
        && std::env::var_os("CADRA_DEPLOYED").is_some();
    let job = private.path().canonicalize()?.join("job");
    std::fs::create_dir(&job)?;
    let dedup = private.path().canonicalize()?.join("dedup");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dedup)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dedup)?;
    let outbox = job.join("outbox");
    std::fs::create_dir(&outbox)?;
    let product = matches!(
        phase.as_str(),
        "transcript"
            | "publish"
            | "resume"
            | "resume-denied"
            | "late"
            | "denied"
            | "receipt-timeout"
            | "full"
            | "lease"
            | "rekey"
            | "track-loss"
    );
    let systemd = phase == "publish" && desktop && std::env::var_os("COTEST_CADRA_UNIT").is_some();
    let unit = |action: &str| -> Result<Command> {
        let mut cmd = Command::new("wsl.exe");
        cmd.arg("-d")
            .arg(std::env::var_os("COTEST_MEDIA_DISTRO").context("distro")?)
            .args(["-u", "root", "--exec", "/usr/bin/python3", "-I", "-B"])
            .arg(std::env::var_os("COTEST_CADRA_UNIT").context("unit")?)
            .arg(action)
            .arg(std::env::var_os("COTEST_CADRA_JOB").context("unit job")?);
        if matches!(action, "start" | "restore") {
            cmd.arg(station.base_url().as_str())
                .arg(station.service_id().as_str())
                .arg(station.trust_domain().as_str())
                .arg(format!("{did}#capture"))
                .arg("recording-focus");
        }
        Ok(cmd)
    };
    let mut command = if systemd {
        let ca = station.tls_ca_path().context("worker CA")?.canonicalize()?;
        let ca = ca
            .to_str()
            .context("CA path")?
            .trim_start_matches(r"\\?\")
            .replace('\\', "/");
        ensure!(ca.as_bytes().get(1..3) == Some(&b":/"[..]));
        ensure!(
            unit("stage")?
                .arg(std::env::var_os("COTEST_CADRA_LINUX").context("Linux worker")?)
                .arg(format!("/mnt/{}{}", ca[..1].to_ascii_lowercase(), &ca[2..]))
                .status()?
                .success()
        );
        unit("start")?
    } else if product {
        let mut cmd = if desktop {
            let mut runner = Command::new(std::env::var_os("CADRA_PYTHON").context("Python")?);
            runner
                .args(["-I", "-B"])
                .arg(std::env::var_os("CADRA_DEPLOYED").context("supervisor")?);
            runner
        } else {
            Command::new(std::env::var_os("CADRA_WORKER").context("Cadra worker required")?)
        };
        cmd.env_clear()
            .env("CADRA_STATION", station.base_url().as_str())
            .env("CADRA_DESTINATION", station.service_id().as_str())
            .env("CADRA_DOMAIN", station.trust_domain().as_str())
            .env("CADRA_SIGNING_METHOD", format!("{did}#capture"))
            .env("CADRA_FOCUS", "recording-focus")
            .env("CADRA_DEDUP_DIR", &dedup)
            .env("CADRA_OUTBOX", &outbox)
            .env(
                "CADRA_TRUST_ROOT",
                station.tls_ca_path().context("worker CA")?,
            );
        if desktop {
            let protected = private.path().canonicalize()?.join("identity.dpapi");
            let provision = || {
                Command::new(std::env::var_os("CADRA_PYTHON").unwrap())
                    .args(["-I", "-B"])
                    .arg(std::env::var_os("CADRA_DEPLOYED").unwrap())
                    .arg("--provision")
                    .env_clear()
                    .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
                    .env("CADRA_PROTECTED_KEY", &protected)
                    .output()
            };
            ensure!(provision()?.status.success());
            ensure!(protected.metadata()?.len() > 32 && !provision()?.status.success());
            cmd.env("CADRA_JOB", &job)
                .env("CADRA_PROTECTED_KEY", protected);
        }
        cmd
    } else {
        let mut cmd = Command::new(&binary);
        cmd.env_clear()
            .env(
                "CADRA_TEST_SEGMENT",
                if during { "during" } else { "after" },
            )
            .env(
                "SSL_CERT_FILE",
                station.tls_ca_path().context("no scoped TLS root")?,
            )
            .env("CADRA_TEST_STATION", station.base_url().as_str())
            .env("CADRA_TEST_DESTINATION", station.service_id().as_str())
            .env("CADRA_TEST_DOMAIN", station.trust_domain().as_str())
            .env("CADRA_TEST_DID", did.as_str())
            .args([
                "--ignored",
                "--exact",
                "delivery::interop_peer::independent_coland_peer",
                "--nocapture",
            ]);
        cmd
    };
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    if product && !desktop {
        getrandom::fill(&mut *seed)?;
        command.env("CADRA_KEY_PIPE", "1");
    }
    if proof.is_some() {
        command.env("CADRA_TEST_TRACE_UPLOAD", "1");
    }
    // Preserve the caller's Windows temporary directories after env_clear.
    if cfg!(windows) && !systemd {
        for key in ["TEMP", "TMP"] {
            if let Some(path) = std::env::var_os(key) {
                command.env(key, path);
            }
        }
    }
    let db = station
        .owned_database_url()
        .context("owned Station database")?
        .to_owned();
    let visible = vec![PlaintextVisibleService::new(
        source.clone(),
        arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleServiceKind::MediaService,
        vec![arkret_wire::PlaintextDataClassKind::MediaPlaintext],
        vec![
            if transcript {
                "transcription"
            } else {
                "recording"
            }
            .into(),
        ],
        PlaintextServiceVisibility::PrivatePlaintext,
    )];
    let footprint = realm_business_footprint(&db, realm.as_str()).await?;
    let current: RealmPolicyBundlePayload = serde_json::from_value(
        footprint["realm_policy_bundle_current_states"][0]["value"].clone(),
    )?;
    let policy_revision = current.policy_revision + 1;
    let mut bundle = current.restate(policy_revision);
    bundle.media_service_decryption_allowed = Some(true);
    let base = format!("https://{address}");
    let descriptor_payload = json!({"value":{"service_id":source,"recording_supported":true,"transcription_supported":transcript,
        "foci":[{"focus_handle":"recording-focus","focus_kind":"livekit","token_endpoint":format!("{}/token",base),"connect_url":base.replace("https:","wss:")} ]}});
    let policy_original = owner_event(
        &member,
        &realm,
        EventKind::RealmSettingsUpdate,
        member
            .client
            .settings_update_payload(
                realm.as_str(),
                json!({
                    "policy_components":bundle,"media_service":descriptor_payload["value"],
                    "plaintext_visible_services":visible
                }),
            )
            .await?,
    )
    .await
    .context("publish Realm capture policy, descriptor and visibility atomically")?;
    let grant = grant_start(&member, &realm, transcript)
        .await
        .context("publish recording capability")?;
    ensure!(grant.event.kind == EventKind::CapabilityGrant);
    let initiator = GrantId::from_event_id(&grant.event.event_id);
    eprintln!(
        "Realm policy, exact service visibility and recording grant committed. No media capture claimed."
    );
    let create = owner_event(
        &member,
        &realm,
        EventKind::CallCreate,
        json!({"initial_state":"ringing"}),
    )
    .await?;
    let call = CallId::from_event_id(&create.event.event_id);
    let join = owner_event(
        &member,
        &realm,
        EventKind::CallState,
        json!({"call_id":call,"roster_delta":{"operation":"join","participant":{
            "actor_id":member.actor,"endpoint":{"kind":"device","device_id":member.device}
        }}}),
    )
    .await?;
    let scope = ScopeRef::Call {
        parent_scope: Box::new(ScopeRef::realm(realm.clone())),
        call_id: call.clone(),
    };
    let (mut group, genesis) = genesis(&member, &realm, &scope).await?;
    let _active=owner_event(&member,&realm,EventKind::CallState,json!({"call_id":call,"state_transition":{"from":"ringing","to":"active"},"focus":{"call_topology_kind":"sfu","session_focus":"recording-focus"}})).await?;
    let own = member
        .client
        .sdk()
        .own_station_result_client()?
        .context("actual issuer host source absent")?;
    let current = own
        .snapshot_head(&arkret_wire::StreamRef::Realm {
            realm_id: (realm).clone(),
        })
        .await?;
    let value = mls_current(current.value()?, &scope)?;
    let key_ref: EncryptedAttachmentKeyRef = serde_json::from_value(
        json!({"algorithm":"MLS","group_state_ref":value.current_mls_commit_event_ref}),
    )?;
    let material = own
        .self_mls_group_state_material(&material_request(&member, &value, &genesis)?)
        .await?;
    // Arm the single-use worker only after policy, membership and MLS setup.
    // Its registration deadline still covers Start, lease issuance and track selection.
    // Importing native RTC libraries can exceed the registration budget.
    // Warm the isolated recorder before spawning a time-bounded signer.
    let track = if matches!(
        phase.as_str(),
        "transcript"
            | "publish"
            | "resume"
            | "resume-denied"
            | "full"
            | "lease"
            | "rekey"
            | "track-loss"
    ) {
        let mut cmd = if let Some(python) = std::env::var_os("COTEST_MEDIA_PYTHON") {
            Command::new(python)
        } else if cfg!(windows) {
            let mut wsl = Command::new("wsl.exe");
            wsl.args([
                "-d",
                &std::env::var("COTEST_MEDIA_DISTRO")?,
                "--exec",
                "python3",
            ]);
            wsl
        } else {
            Command::new("python3")
        };
        cmd.args([
            "-I",
            "-B",
            "-c",
            include_str!("../../../scripts/cadra-audio-track.py"),
        ])
        .arg(std::env::var("COTEST_MEDIA_SERVER")?);
        cmd.arg(std::env::var("COTEST_MEDIA_PACKAGES").unwrap_or_default())
            .arg(std::env::var("CADRA_RECORDER")?)
            .arg(std::env::var("COLAND_LEASE_CONTROL")?)
            .arg(coland_storage::RECORDING_SUBSCRIBER_LEASE_SECS.to_string());
        let mut peer = cmd
            .env_remove("COTEST_COLAND_DATABASE_URL")
            .env_remove("COTEST_COAUTH_DATABASE_URL")
            .stderr(Stdio::piped())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // WSL inherits a separate Windows file offset. Drain through the parent
        // so its diagnostics cannot overwrite already verified phase markers.
        let diagnostic = peer.stderr.take().context("RTC diagnostics")?;
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut BufReader::new(diagnostic), &mut std::io::stderr());
        });
        writeln!(
            peer.stdin.as_mut().context("SFU setup")?,
            "{}",
            json!([live_key, live_secret])
        )?;
        let mut stdout = BufReader::new(peer.stdout.take().context("track output")?);
        loop {
            let mut line = String::new();
            ensure!(
                stdout.read_line(&mut line)? != 0,
                "LiveKit runtime unavailable"
            );
            if line.trim() == "ARMED" {
                break;
            }
        }
        peer.stdout = Some(stdout.into_inner());
        Some(peer)
    } else {
        None
    };

    if phase == "denied" {
        command.stderr(Stdio::piped());
    }
    let mut child = command
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_default(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = BufReader::new(child.stdout.take().context("Cadra stdout")?);
    let producer_pid = child.id();
    if product && !desktop {
        child
            .stdin
            .as_mut()
            .context("key pipe")?
            .write_all(&*seed)?;
    }
    fn receive(output: &mut impl BufRead, prefix: &str) -> Result<String> {
        loop {
            let mut line = String::new();
            ensure!(
                output.read_line(&mut line)? != 0,
                "Cadra closed before {prefix}"
            );
            if let Some(value) = line.trim().strip_prefix(prefix) {
                return Ok(value.to_owned());
            }
        }
    }
    if systemd {
        let uid = receive(&mut output, "CADRA_SERVICE_UID=")?.parse::<u32>()?;
        ensure!(uid != 0);
        eprintln!("Cadra isolated service UID {uid}");
    }
    let key_agreement_public = receive(&mut output, "CADRA_KEY_AGREEMENT=")?;
    let recipient_hpke_public = decode_x25519_multikey_multibase(&key_agreement_public)?;
    let public = receive(&mut output, "CADRA_PUBLIC=")?;
    let method = format!("{did}#capture");
    let key_agreement_method = format!("{did}#key-agreement");
    let doc = Document(json!({
        "id": did,
        "verificationMethod": [
            {
                "id": method,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": public,
            },
            {
                "id": key_agreement_method,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key_agreement_public,
            },
        ],
        "assertionMethod": [method],
        "keyAgreement": [key_agreement_method],
    }));
    let origin = tokio::spawn(async move {
        Server::new(acceptor)
            .serve(Router::with_path(".well-known/did.json").get(doc))
            .await;
    });
    let mut pipe = child.stdin.take().context("Cadra stdin")?;
    writeln!(pipe, "go")?;
    receive(&mut output, "CADRA_WAITING")?;
    let source_text = source.to_string();
    let database = db.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut pg=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=pg.query_one("SELECT (SELECT count(*) FROM federation_signature_nonces WHERE source_service_id=$1),
            (SELECT count(*) FROM capture_blob_attempts),(SELECT count(*) FROM capture_blob_commits)",&[&source_text])?;
        ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(if product {0} else {2},0,0),"unexpected nonce or upload state");
        Ok(())
    }).await??;
    if product {
        eprintln!("Single-use Cadra worker registered, no prior storage");
    } else {
        eprintln!(
            "Independent Cadra signed twice, exact transport replay refused, no unauthorized storage"
        );
    }
    let start_payload = CallRecordingStartPayload {
        call_id: call.clone(),
        recording_id: CallRecordingId::new("native-segment-1")?,
        capture_producer:
            arkret_models_collaboration::events_payloads::call::CaptureProducer::MediaService {
                service_id: source.clone(),
            },
        capture_kind: if transcript {
            RecordingCaptureKind::Transcript
        } else {
            RecordingCaptureKind::Recording
        },
        mode: RecordingMode::AudioOnly,
        visible_notice: VisibleCaptureNotice,
        capture_metadata: RecordingStartMetadata {
            key_ref: Some(key_ref.clone()),
            retention: CallRecordingRetention {
                retention_expires_at: Some(
                    arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1),
                ),
                deletion_trigger: None,
                audit_lock: None,
                consent_confirmed: Some(true),
            },
        },
    };
    let mut start_event = member
        .client
        .author_event(
            realm.as_str(),
            EventKind::CallRecordingStart.as_str(),
            serde_json::to_value(&start_payload)?,
        )
        .await?;
    start_event.authorization_ref =
        Some(arkret_wire::AuthorizationRef::new(initiator.as_str()).map_err(anyhow::Error::msg)?);
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut start_event,
        member.key.to_bytes(),
    )?;
    let sent = arkret_canonical::Timestamp::now();
    let start = submit(&member, &start_event).await?;
    let received = arkret_canonical::Timestamp::now();
    if offset != 0 {
        let skew = jiff::SignedDuration::from_millis(offset);
        ensure!(
            (sent + skew..=received + skew).contains(&start.commit.committed_at),
            "Start did not use the requested governor clock"
        );
        eprintln!("Verified Start signed on governor clock {offset:+} ms relative to Cadra");
    }
    verify_owned_originals(&member, &[&policy_original]).await?;
    let verified = verify_owned_originals(&member, &[&genesis, &start]).await?;
    let bound = arkret::call_recording::BoundRecordingSource::bind(
        &group,
        current,
        material,
        &verified[0].0,
        &verified[0].1,
        &verified[0].0,
        &verified[0].1,
    )?;
    let fence = bound.new_writer_fence()?;
    eprintln!("Station accepted Start and MLS writer fence");
    let authorized = if transcript {
        (
            None,
            Some(bound.begin_transcript(
                &group,
                &fence,
                &verified[1].0,
                &verified[1].1,
                "recording-focus".into(),
                arkret_mls::call_recording::RecordingStreamParameters {
                    segment_bytes: 262144,
                    media_type: "text/plain".into(),
                    digest_suite: arkret_canonical::DigestSuite::Sha256,
                },
            )?),
        )
    } else {
        (
            Some(bound.begin_recording(
                &group,
                &fence,
                &verified[1].0,
                &verified[1].1,
                "recording-focus".into(),
                arkret_mls::call_recording::RecordingStreamParameters {
                    segment_bytes: 262144,
                    media_type: "audio/ogg".into(),
                    digest_suite: arkret_canonical::DigestSuite::Sha256,
                },
            )?),
            None,
        )
    };
    let context = CallRecordingEncryptionContext {
        scope_ref: start.event.scope_ref.clone(),
        call_id: call.clone(),
        recording_id: start_payload.recording_id.clone(),
        recording_start_event_id: start.event.event_id.clone(),
        origin: CaptureOrigin::MediaService {
            focus_handle: "recording-focus".into(),
            media_service_id: source.clone(),
        },
    };
    let text_context =
        arkret_models_collaboration::events_payloads::call::CallTranscriptEncryptionContext {
            scope_ref: context.scope_ref.clone(),
            call_id: call.clone(),
            recording_id: context.recording_id.clone(),
            origin: context.origin.clone(),
            transcript_start_event_id: start.event.event_id.clone(),
        };
    let start_time = arkret_wire::ProtocolTimeToleranceScenario::CaptureStart;
    let deadline = start.commit.committed_at
        + jiff::SignedDuration::from_millis(
            start_time
                .rule()
                .max_lifetime_ms
                .context("missing capture Start bound")?,
        );
    ensure!(start_time.accepts_window(start.commit.committed_at, deadline, received));
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let fresh = own.snapshot_head(&stream).await?;
    let snapshot = fresh.value()?;
    snapshot.validate_coverage()?;
    ensure!(
        snapshot
            .visible_stream_heads
            .iter()
            .any(|h| h.stream_ref == stream && h.commit_id == start.commit.commit_id),
        "Start no longer at the isolated Realm head"
    );
    ensure!(mls_current(snapshot, &scope)? == value);
    for selector in if transcript {
        [
            CurrentSelector::CallTranscriptState {
                call_id: call.clone(),
                recording_id: start_payload.recording_id.clone(),
            },
            CurrentSelector::CallTranscriptArtifact {
                call_id: call.clone(),
                recording_id: start_payload.recording_id.clone(),
            },
        ]
    } else {
        [
            CurrentSelector::CallRecordingState {
                call_id: call.clone(),
                recording_id: start_payload.recording_id.clone(),
            },
            CurrentSelector::CallRecordingArtifact {
                call_id: call.clone(),
                recording_id: start_payload.recording_id.clone(),
            },
        ]
    } {
        ensure!(snapshot.current_state_entries.iter().any(|row| matches!(row,CurrentState::Value{selector:s,revision,..} if s==&selector && revision.commit_id==start.commit.commit_id)),"Start current absent");
    }
    let lease = if track.is_some() {
        let lease = station_lease(&lease_dir, &start, &source).await?;
        ensure!(
            lease["issuer"] == live_key
                && lease["start"] == json!(start.event.event_id)
                && lease["cut"] == json!(start.commit.commit_id)
                && lease["service"] == json!(source)
                && lease["until"].as_i64().is_some_and(|at| at
                    <= start.commit.committed_at.as_second()
                        + coland_storage::RECORDING_SUBSCRIBER_LEASE_SECS
                    && at
                        >= arkret_canonical::Timestamp::now().as_second()
                            + (capture_ms / 1000 + 9) as i64),
            "governor refused the admitted recording lease"
        );
        Some(lease)
    } else {
        None
    };
    let media_deadline = match &lease {
        Some(lease) => arkret_canonical::Timestamp::from_second(
            lease["until"].as_i64().context("lease expiry")?,
        )?,
        None => deadline,
    };
    let deadline = deadline.min(media_deadline);
    let (sender_public_key_multibase, deadline_wire, handoff) = {
        use ed25519_dalek::Signer as _;

        #[derive(serde::Serialize)]
        struct HandoffSigningTranscript<'a> {
            context: &'static str,
            binding: &'a arkret_crypto::call_recording::handoff::CaptureDekBinding,
            sealed_dek: &'a str,
            sender_actor_id: &'a arkret_wire::ActorId,
            sender_verification_method: &'a arkret_wire::DidUrl,
            #[serde(
                serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp"
            )]
            expires_at: arkret_canonical::Timestamp,
        }

        let secret = zeroize::Zeroizing::new(if transcript {
            arkret_mls::derive_rtc_transcript_key(&group, &text_context)?
        } else {
            arkret_mls::derive_rtc_recording_key(&group, &context)?
        });
        ensure!(secret.len() == 32 && arkret_canonical::Timestamp::now() < deadline);
        let dek = zeroize::Zeroizing::new(<[u8; 32]>::try_from(secret.as_slice())?);
        let recipient_key_id =
            arkret_wire::DidUrl::new(key_agreement_method.clone()).map_err(anyhow::Error::msg)?;
        let dek_binding = arkret_crypto::call_recording::handoff::CaptureDekBinding {
            service_id: source.clone(),
            recipient_key_id,
            capture_kind: start_payload.capture_kind,
            scope_ref: start.event.scope_ref.clone(),
            call_id: call.clone(),
            focus_handle: "recording-focus".to_owned(),
            recording_id: start_payload.recording_id.clone(),
            start_event_id: start.event.event_id.clone(),
            start_commit_id: start.commit.commit_id.clone(),
            policy_revision,
            mls_epoch: value.epoch,
        };
        let sealed_dek = dek_binding.seal(&recipient_hpke_public, &dek)?;
        let transcript_bytes = arkret_canonical::canonical_json_bytes(&HandoffSigningTranscript {
            context: "ak.rtc_capture_dek_handoff.v1",
            binding: &dek_binding,
            sealed_dek: &sealed_dek,
            sender_actor_id: &member.actor,
            sender_verification_method: &member.method,
            expires_at: deadline,
        })?;
        let handoff_sig = Base64UrlString::new(arkret_canonical::base64url_encode(
            member.key.sign(&transcript_bytes).to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?;
        let sender_public_key_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            member.key.verifying_key().as_bytes(),
        );
        let deadline_wire = arkret_canonical::format_timestamp_canonical(deadline);
        let handoff = json!({
            "sender_actor_id": member.actor,
            "sender_verification_method": member.method,
            "sealed_dek": sealed_dek,
            "expires_at": deadline_wire,
            "signature": handoff_sig,
        });
        (sender_public_key_multibase, deadline_wire, handoff)
    };
    let admit = |pipe: &mut std::process::ChildStdin,
                 output: &mut BufReader<std::process::ChildStdout>,
                 selection: &Value|
     -> Result<()> {
        ensure!(arkret_canonical::Timestamp::now() < deadline);
        writeln!(
            pipe,
            "{}",
            json!({
                "start":start, "policy":policy_original, "mls_state":genesis,
                "sender_public_key_multibase":sender_public_key_multibase,
                "delivery_deadline":deadline_wire,
                "media_deadline":arkret_canonical::format_timestamp_canonical(media_deadline),
                "duration_ms":capture_ms, "selection":selection
            })
        )?;
        writeln!(pipe, "{handoff}")?;
        receive(output, "CADRA_ADMITTED")?;
        Ok(())
    };
    let selection;
    let audio = if let Some(mut peer) = track {
        let mut control = peer.stdin.take().context("recorder control")?;
        let mut frames = BufReader::new(peer.stdout.take().context("recorder output")?);
        let mut lease = lease.context("missing lease")?;
        lease["samples"] = json!(capture_samples);
        let mut observed_track = None;
        // Prepare the proposal before PCM starts. The Station still commits it
        // only after live samples arrive. Local MLS work must not exhaust the
        // bounded recorder queue while the governor withholds a permit.
        let mut rekey = if phase == "rekey" {
            let binding = MlsGovernanceBindingPayload::new(
                scope.clone(),
                Some(genesis.event.event_id.clone()),
                value.epoch,
                value.epoch + 1,
                value.current_key_access_revision,
            )?;
            let transition = group.self_update_commit_with_governance_binding(&binding)?;
            let (payload, material) = mls::commit_payload_with_public_material(
                &group,
                genesis.event.event_id.clone(),
                value.current_key_access_revision,
                &transition,
                binding,
            )?;
            let mut next_event = member
                .client
                .author_event(
                    realm.as_str(),
                    EventKind::MlsCommit.as_str(),
                    serde_json::to_value(payload)?,
                )
                .await?;
            next_event.scope_ref = scope.clone();
            crate::harness::refresh_typed_event_proof_with_signing_seed(
                &mut next_event,
                member.key.to_bytes(),
            )?;
            let next_submission =
                arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
                    arkret_wire::MlsCommitSubmission {
                        mls_group_state_material: Some(material),
                        approval_signatures: None,
                        recovery_source: None,
                        commit_event: next_event.clone(),
                        welcomes: Vec::new(),
                        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
                    },
                );
            Some((next_submission, next_event.event_id))
        } else {
            None
        };
        let mut revoke = if phase == "lease" {
            Some(
                member
                    .client
                    .author_event(
                        realm.as_str(),
                        EventKind::CapabilityRevoke.as_str(),
                        json!({"grant_id":initiator,"expected_commit_id":grant.commit.commit_id}),
                    )
                    .await?,
            )
        } else {
            None
        };
        eprintln!("Governor issued scoped subscriber lease at original Start");
        writeln!(
            control,
            "{}",
            if let Some(sample) = speech {
                json!([lease, sample])
            } else {
                json!([lease])
            }
        )?;
        // Admission, one permit per frame, then one final release after disconnect.
        let frame_samples = if capture_samples >= 48000 { 4800 } else { 480 };
        let required_checks = capture_samples / frame_samples + 2;
        let mut seq = 0usize;
        let mut revoked = false;
        let mut line = String::new();
        loop {
            line.clear();
            ensure!(frames.read_line(&mut line)? > 0, "recorder disconnected");
            if let Some(raw) = line.strip_prefix("TRACK ") {
                ensure!(observed_track.is_none() && seq == 0);
                let track: [String; 3] = serde_json::from_str(raw)?;
                ensure!(
                    lease["room"].as_str() == Some(track[0].as_str())
                        && track[1] == "publisher"
                        && !track[2].is_empty()
                );
                admit(&mut pipe, &mut output, &json!(track))?;
                observed_track = Some(track);
                continue;
            }
            if line.starts_with("PCM_BYTES=")
                || matches!(line.trim(), "EVICTED_DENIED" | "TRACK_LOST")
            {
                selection = json!(observed_track.context("missing selected RTC track")?);
                break;
            }
            let Some(request) = line.strip_prefix("CHECK ") else {
                continue;
            };
            ensure!(observed_track.is_some(), "unbound RTC track");
            let (number, count) = request
                .trim()
                .split_once(' ')
                .context("malformed recorder gate")?;
            ensure!(!revoked && number.parse::<usize>()? == seq && seq < required_checks);
            let samples = count.parse::<usize>()?;
            ensure!(samples == seq.saturating_sub(1) * frame_samples);
            if phase == "track-loss" && samples > 0 {
                writeln!(control, "unpublish")?;
                continue;
            }
            if phase == "rekey" && samples > 0 {
                let (next_submission, event_id) = rekey.take().context("missing rekey proposal")?;
                let (status, result) =
                    crate::scenarios::mls_lifecycle_live::post_mls_with_exact_retry(
                        &member.client,
                        &next_submission,
                    )
                    .await?;
                ensure!(
                    status == reqwest::StatusCode::OK,
                    "MLS update {status} {}",
                    result["detail"]
                );
                // Evict on acceptance. A slow verification read must not leave the
                // subscriber connected until the bounded PCM queue overflows.
                writeln!(control, "deny")?;
                let next = mls::accepted_full_view(&member.client, &event_id).await?;
                fence.with_epoch_install(|| group.install_accepted_commit(&next, &value))?;
                let next_current = own
                    .snapshot_head(&arkret_wire::StreamRef::Realm {
                        realm_id: (realm).clone(),
                    })
                    .await?;
                let next_value = mls_current(next_current.value()?, &scope)?;
                ensure!(
                    next_value.current_mls_commit_event_ref == next.event.event_id,
                    "native current did not adopt actual Q1"
                );

                ensure!(next_value.epoch == value.epoch + 1);
                ensure!(
                    fence
                        .with_media_delivery(&group, bound.installed_epoch()?, || Ok(()))
                        .is_err()
                );
                revoked = true;
                eprintln!("Installed new MLS epoch; old writer refused at sample {samples}");
            }
            if phase == "lease" && samples > 0 {
                let event = revoke.take().context("missing revocation proposal")?;
                submit_and_expect_commit(
                    &member.client,
                    &member.account,
                    member.device.as_str(),
                    &event,
                )
                .await?;
                writeln!(control, "deny")?;
                let revoked_grant =
                    mls::accepted_full_view(&member.client, &event.event_id).await?;
                verify_owned_originals(&member, &[&revoked_grant]).await?;
                revoked = true;
            }
            // Keep full MLS snapshots at admission and final release. For each
            // intervening resume frame require both the exact verified Start
            // original and its unchanged position at the live Realm head.
            // A listing alone cannot prove the signed event or MLS binding.
            if matches!(phase.as_str(), "resume" | "resume-denied")
                && seq > 0
                && seq + 1 < required_checks
            {
                let request = arkret_wire::StreamScanRequestBody {
                    stream_ref: stream.clone(),
                    direction: arkret_wire::StreamScanDirection::Before(None),
                    limit: 1,
                };
                let (page, latest) = tokio::try_join!(
                    own.realm_streams_page(&realm, None, 2),
                    own.scan_commit_stream(&request)
                )?;
                let listing = page.value()?;
                ensure!(!listing.has_more && listing.next_cursor.is_none());
                let mut heads = listing
                    .streams
                    .iter()
                    .filter(|row| row.stream_ref(&realm) == stream);
                let head = heads.next().context("missing recording Realm head")?;
                ensure!(
                    heads.next().is_none()
                        && head.head_commit_ref == start.commit.commit_id
                        && Some(head.next_position) == start.commit.stream_position.checked_add(1)
                );
                ensure!(matches!(latest.value()?.committed_events.as_slice(),
                    [arkret_wire::CommittedEventView::Full(original)] if original == &start));
                ensure!(arkret_canonical::Timestamp::now() < media_deadline);
                writeln!(control, "allow {seq}")?;
                seq += 1;
                continue;
            }
            let live = own.snapshot_head(&stream).await?;
            let active = live
                .value()?
                .visible_stream_heads
                .iter()
                .any(|h| h.stream_ref == stream && h.commit_id == start.commit.commit_id);
            if revoked {
                ensure!(!active);
                ensure!(
                    station_lease(&lease_dir, &start, &source).await?.is_null(),
                    "stale source received new lease"
                );
                eprintln!("Governor refused renewal at stale Start");
            } else {
                ensure!(
                    active
                        && mls_current(live.value()?, &scope)? == value
                        && arkret_canonical::Timestamp::now() < media_deadline
                );
                writeln!(control, "allow {seq}")?;
            }
            seq += 1;
        }
        drop(control);
        let mut samples = zeroize::Zeroizing::new(Vec::new());
        if line.starts_with("PCM_BYTES=") {
            ensure!(line.trim() == format!("PCM_BYTES={}", capture_samples * 2));
            samples.resize(capture_samples * 2, 0u8);
            frames.read_exact(&mut samples)?;
            ensure!(frames.read(&mut [0; 1])? == 0);
        }
        ensure!(peer.wait()?.success());
        if matches!(phase.as_str(), "lease" | "rekey" | "track-loss") {
            if phase == "track-loss" {
                ensure!(!revoked && line.trim() == "TRACK_LOST");
                eprintln!("Selected track disappeared while its frame permit was pending");
            } else {
                ensure!(revoked && line.trim() == "EVICTED_DENIED");
                eprintln!("SFU evicted old subscriber and confirmed absence");
            }
            writeln!(pipe, "abort")?;
            ensure!(child.wait()?.success());
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut pg=postgres::Client::connect(&db,postgres::NoTls)?;
                let row=pg.query_one("SELECT (SELECT count(*) FROM capture_blob_commits),(SELECT count(*) FROM capture_blob_attempts WHERE reserved_bytes<>0),(SELECT count(*) FROM blobs WHERE capture_bytes IS NOT NULL)",&[])?;
                ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(0,0,0));
                Ok(())
            }).await??;
            origin.abort();
            if phase == "track-loss" {
                eprintln!("Lost track released no samples, reservation or Blob");
            } else {
                eprintln!("Revoked recorder released no samples, reservation or Blob");
            }
            return Ok(());
        }
        ensure!(!revoked && seq == required_checks);
        eprintln!("Verified {seq} ordered RTC permit checks");
        ensure!(
            samples.len() == capture_samples * 2
                && samples
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|v| i16::from_le_bytes(*v) > 500)
        );
        if transcript {
            let mut engine = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    "../cadra/recorder/windows_transcribe.ps1",
                    "-Language",
                    "en-US",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            engine
                .stdin
                .take()
                .context("speech input")?
                .write_all(&samples)?;
            let result = engine.wait_with_output()?;
            eprintln!(
                "Synthetic speech recognition status {} bytes {}",
                result.status,
                result.stdout.len()
            );
            ensure!(
                result.status.success()
                    && std::str::from_utf8(&result.stdout)?
                        .to_ascii_lowercase()
                        .contains("hello world"),
                "selected track did not yield expected speech"
            );
            eprintln!("LiveKit selected track recognized by Windows speech");
            result
        } else {
            eprintln!(
                "LiveKit subscriber captured {capture_samples} samples of the selected audio track"
            );
            let mut encoder = Command::new("ffmpeg")
                .args([
                    "-nostdin",
                    "-loglevel",
                    "error",
                    "-f",
                    "s16le",
                    "-ar",
                    "48000",
                    "-ac",
                    "1",
                    "-i",
                    "pipe:0",
                    "-c:a",
                    "libopus",
                    "-f",
                    "ogg",
                    "pipe:1",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            // A full segment fills both OS pipes. Drain compressed output
            // while feeding PCM or the encoder can block before consuming it.
            let mut stdin = encoder.stdin.take().context("encoder input")?;
            let feeder = std::thread::spawn(move || stdin.write_all(&samples));
            let encoded = encoder.wait_with_output();
            feeder
                .join()
                .map_err(|_| anyhow::anyhow!("encoder input thread failed"))??;
            encoded?
        }
    } else {
        selection = json!([
            start.commit.commit_id,
            source,
            if proof.is_some() {
                "fixture-silence"
            } else {
                "fixture-sine"
            }
        ]);
        if product {
            admit(&mut pipe, &mut output, &selection)?;
        }
        Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                if proof.is_some() {
                    "anullsrc=r=48000:cl=mono:d=0.25"
                } else {
                    "sine=frequency=440:duration=0.25:sample_rate=48000"
                },
                "-c:a",
                "libopus",
                "-f",
                "ogg",
                "pipe:1",
            ])
            .output()?
    };
    ensure!(audio.status.success() && (transcript || audio.stdout.starts_with(b"OggS")));
    if product {
        writeln!(pipe, "{}", audio.stdout.len())?;
    } else {
        writeln!(
            pipe,
            "{}",
            json!([
                start,
                policy_original,
                genesis,
                sender_public_key_multibase,
                context,
                deadline_wire,
                audio.stdout.len(),
                selection
            ])
        )?;
        writeln!(pipe, "{handoff}")?;
    }
    pipe.write_all(&audio.stdout)?;
    receive(&mut output, "CADRA_SEALED")?;
    drop(authorized);
    let transition_key = if transcript {
        "transcript_transition"
    } else {
        "recording_transition"
    };
    let stop=owner_event(&member,&realm,EventKind::CallState,json!({"call_id":call,(transition_key):{"recording_id":start_payload.recording_id,"from":if transcript {"transcribing"}else{"recording"},"to":"stopped"}})).await?;
    verify_owned_originals(&member, &[&stop]).await?;
    ensure!(stop.commit.previous_commit_ref.as_ref() == Some(&start.commit.commit_id));
    if phase == "denied" {
        let revoke = owner_event(
            &member,
            &realm,
            EventKind::CapabilityRevoke,
            json!({"grant_id":initiator,"expected_commit_id":grant.commit.commit_id}),
        )
        .await?;
        verify_owned_originals(&member, &[&revoke]).await?;
    }
    writeln!(pipe, "{}", json!(stop))?;
    let db_check = db.clone();
    let event_id = start.event.event_id.to_string();
    let mut private_path = None;
    let mut held = None;
    if during {
        receive(&mut output, "CADRA_PARTIAL")?;
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut pg=postgres::Client::connect(&db_check,postgres::NoTls)?;
            for _ in 0..200 {
                if pg.query_one("SELECT EXISTS(SELECT 1 FROM capture_blob_attempts WHERE start_event_id=$1 AND attempt_id IS NOT NULL AND reserved_bytes>0 AND expires_at>clock_timestamp())",&[&event_id])?.get::<_,bool>(0) {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            anyhow::bail!("no live reservation during paused HTTPS transfer")
        }).await??;
        eprintln!("Station reserved bytes before revocation");
    } else {
        let intent = if product {
            let digest = receive(&mut output, "CADRA_INTENT=")?;
            Some(digest)
        } else {
            None
        };
        let mut traces = Vec::<serde_json::Value>::new();
        if proof.is_some() {
            for _ in 0..2 {
                traces.push(serde_json::from_str(&receive(
                    &mut output,
                    "CADRA_EXCHANGE=",
                )?)?);
            }
        }
        if phase == "denied" {
            let digest = intent.as_deref().context("missing intent")?;
            let path = outbox.join(format!("{digest}.intent"));
            let frozen = std::fs::read(&path)?;
            ensure!(arkret_canonical::canonical::sha256_hex(&frozen) == digest);
            for attempt in 0..2 {
                if attempt > 0 {
                    child = command.env("CADRA_RESUME_INTENT", digest).spawn()?;
                    pipe = child.stdin.take().context("resume stdin")?;
                    output = BufReader::new(child.stdout.take().context("resume stdout")?);
                    pipe.write_all(&*seed)?;
                    ensure!(receive(&mut output, "CADRA_PUBLIC=")? == public);
                    writeln!(pipe, "go")?;
                    receive(&mut output, "CADRA_WAITING")?;
                    writeln!(pipe, "{}", json!(stop.commit.commit_id))?;
                    ensure!(receive(&mut output, "CADRA_INTENT=")? == digest);
                }
                ensure!(!child.wait()?.success());
                let mut reason = String::new();
                BufReader::new(child.stderr.take().context("worker stderr")?)
                    .read_line(&mut reason)?;
                ensure!(reason.trim() == "Cadra upload rejected HTTP 403");
                ensure!(
                    std::fs::read(&path)? == frozen && std::fs::read_dir(&outbox)?.count() == 1
                );
            }
            eprintln!("Rejected upload and resume preserved one frozen intent");
            origin.abort();
            return Ok(());
        }
        let blob = receive(&mut output, "CADRA_RECEIPT=")?;
        if phase == "receipt-timeout" {
            await_finalization_deadline(stop.commit.committed_at).await?;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            verify_worker_timeout(&mut child, &outbox, intent.as_deref())?;
            ensure!(std::fs::read_dir(&outbox)?.count() == 1);
            eprintln!("Stalled approval expired without Ready");
            origin.abort();
            return Ok(());
        }
        let mut interrupted = None;
        if matches!(phase.as_str(), "publish" | "resume" | "resume-denied") {
            let intent = intent.as_deref().context("missing frozen intent")?;
            if systemd {
                ensure!(unit("crash")?.arg(intent).status()?.success());
                drop(pipe);
                ensure!(!child.wait()?.success());
                eprintln!("Supervisor killed before signing in isolated Linux worker");
            } else {
                child.kill()?;
                ensure!(!child.wait()?.success());
                ensure!(outbox.join(format!("{intent}.intent")).is_file());
                ensure!(std::fs::read_dir(&outbox)?.count() == 1);
                if desktop {
                    ensure!(std::fs::read_to_string(job.join("intent"))? == intent);
                    eprintln!(
                        "Supervisor killed before signing; only persistent job state and protected service credential retained"
                    );
                } else {
                    command.env("CADRA_RESUME_INTENT", intent);
                }
            }
            let original = committed_upload(&db, &start, &blob).await?;
            ensure!(original["commit"]["stopped_state_commit_id"] == json!(stop.commit.commit_id));
            let revocation = if phase == "resume-denied" {
                let revoke = owner_event(
                    &member,
                    &realm,
                    EventKind::CapabilityRevoke,
                    json!({"grant_id":initiator,"expected_commit_id":grant.commit.commit_id}),
                )
                .await?;
                verify_owned_originals(&member, &[&revoke]).await?;
                command.stderr(Stdio::piped());
                Some(revoke)
            } else {
                None
            };
            child = command.spawn()?;
            pipe = child.stdin.take().context("resume stdin")?;
            output = BufReader::new(child.stdout.take().context("resume stdout")?);
            if !desktop {
                pipe.write_all(&*seed)?;
            }
            ensure!(receive(&mut output, "CADRA_KEY_AGREEMENT=")? == key_agreement_public);
            ensure!(receive(&mut output, "CADRA_PUBLIC=")? == public);
            writeln!(pipe, "go")?;
            receive(&mut output, "CADRA_WAITING")?;
            let live = own.snapshot_head(&stream).await?;
            let snapshot = live.value()?;
            if let Some(revoke) = &revocation {
                // Additional Realm commits can follow revocation. Check the
                // actual grant revision in a snapshot covering the revoke.
                snapshot.validate_coverage()?;
                ensure!(
                    snapshot
                        .visible_stream_heads
                        .iter()
                        .any(|h| h.stream_ref == stream
                            && (h.stream_position > revoke.commit.stream_position
                                || (h.stream_position == revoke.commit.stream_position
                                    && h.commit_id == revoke.commit.commit_id)))
                );
                ensure!(snapshot.current_state_entries.iter().any(|row|matches!(row,
                    CurrentState::Value { selector: CurrentSelector::CapabilityGrant {grant_id}, revision, value, .. }
                        if grant_id == &initiator && revision.commit_id == revoke.commit.commit_id && value["status"] == "revoked"
                )), "revoked grant missing from current snapshot");
            } else {
                ensure!(
                    snapshot
                        .visible_stream_heads
                        .iter()
                        .any(|h| h.stream_ref == stream && h.commit_id == stop.commit.commit_id)
                );
                require_frozen_stop(
                    snapshot,
                    &start,
                    &stop,
                    CurrentSelector::CallRecordingState {
                        call_id: call.clone(),
                        recording_id: start_payload.recording_id.clone(),
                    },
                    CurrentSelector::CallRecordingArtifact {
                        call_id: call.clone(),
                        recording_id: start_payload.recording_id.clone(),
                    },
                )?;
            }
            // The negative probe deliberately supplies the stale Stop to verify
            // the Station checks authority even on an already committed upload.
            writeln!(pipe, "{}", json!(stop.commit.commit_id))?;
            ensure!(receive(&mut output, "CADRA_INTENT=")? == intent);
            if revocation.is_some() {
                ensure!(!child.wait()?.success());
                let mut reason = String::new();
                BufReader::new(child.stderr.take().context("worker stderr")?)
                    .read_line(&mut reason)?;
                ensure!(reason.trim() == "Cadra upload rejected HTTP 403");
                let frozen = std::fs::read(outbox.join(format!("{intent}.intent")))?;
                ensure!(
                    arkret_canonical::canonical::sha256_hex(&frozen) == intent
                        && std::fs::read_dir(&outbox)?.count() == 1
                );
                ensure!(committed_upload(&db, &start, &blob).await? == original);
                ensure!(
                    member
                        .client
                        .get(&format!("/_arkret/self/blobs/{blob}"))
                        .send()
                        .await?
                        .status()
                        == reqwest::StatusCode::NOT_FOUND
                );
                eprintln!("Revoked Stop blocked frozen resume without a new Ready");
                origin.abort();
                return Ok(());
            }
            interrupted = Some(original);
            ensure!(receive(&mut output, "CADRA_RECEIPT=")? == blob);
            eprintln!("Killed before Ready signing and resumed the frozen upload");
        }
        if product {
            let fresh = own.snapshot_head(&stream).await?;
            ensure!(
                fresh
                    .value()?
                    .visible_stream_heads
                    .iter()
                    .any(|h| h.stream_ref == stream && h.commit_id == stop.commit.commit_id)
            );
            writeln!(pipe, "{}", json!([stop.commit.commit_id, true]))?;
            ensure!(receive(&mut output, "CADRA_RECEIPT=")? == blob);
        }
        eprintln!("Station accepted signed upload and re-signed retry {blob}");
        let expected_blob = blob.clone();
        let committed = committed_upload(&db, &start, &blob).await?;
        if let Some(original) = interrupted {
            ensure!(
                committed == original,
                "retry changed ciphertext or upload receipt"
            );
            eprintln!(
                "Fresh Stop authorized frozen upload; original ciphertext and receipt unchanged"
            );
        }
        let cut = own.snapshot_head(&stream).await?;
        ensure!(
            cut.value()?
                .visible_stream_heads
                .iter()
                .any(|h| h.stream_ref == stream && h.commit_id == stop.commit.commit_id)
        );
        writeln!(
            pipe,
            "{}",
            if product {
                json!([stop.commit.commit_id, false])
            } else {
                json!(stop.commit.commit_id)
            }
        )?;
        let handle = if product {
            Some(receive(&mut output, "CADRA_HANDLE=")?)
        } else {
            None
        };
        let event: Event = serde_json::from_str(&receive(&mut output, "CADRA_READY=")?)?;
        if let Some(handle) = &handle {
            ensure!(
                handle
                    == &arkret_canonical::canonical::sha256_hex(
                        arkret_canonical::canonical_json_bytes(&event)?
                    )
            );
        }
        let signed = VerifiedProducerEvent::verify(
            event.clone(),
            &ProducerVerificationContext {
                actor: arkret_wire::ActorId::service(source.clone()),
                verification_method: arkret_wire::DidUrl::new(method.clone())
                    .map_err(anyhow::Error::msg)?,
                public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: arkret_canonical::decode_ed25519_multibase(&public)?.to_vec(),
                },
                digest_suite: arkret_canonical::DigestSuite::Sha256,
            },
        )?;
        let transition = &event.payload[transition_key];
        ensure!(
            event.kind == EventKind::CallState
                && event.scope_ref == start.event.scope_ref
                && transition["expected_commit_id"] == json!(start.commit.commit_id)
                && transition["to"] == "ready"
                && transition["capture_metadata"]["artifact"]["blob_ref"] == expected_blob
        );
        use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
        use arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody;
        let frame = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
            PeerAuthorityForwardEventRequestBody::new(
                arkret_wire::EventAdmissionSubmission::new(event.clone()),
                None,
                None,
                None,
            )?,
        );
        let bytes = arkret_canonical::canonical_json_bytes(&frame)?;
        let restored: PeerAuthoritySubmitRequestBody = serde_json::from_slice(&bytes)?;
        ensure!(bytes == arkret_canonical::canonical_json_bytes(&restored)?);
        let path = format!("/_arkret/self/blobs/{expected_blob}");
        let read = member.client.get(&path).send().await?;
        ensure!(
            read.status() == reqwest::StatusCode::NOT_FOUND,
            "pending capture read returned {}",
            read.status()
        );
        private_path = Some(path);
        if let Some(destination) = proof.as_deref_mut() {
            let executable = std::path::PathBuf::from(&binary);
            *destination = json!({
                "processes":[deployment.coauth.server.native_process_identity()?,
                    station.native_process_identity()?,host.native_process_identity()?,
                    {"role":"cadra_upload_peer","origin":base,"pid":producer_pid,
                     "executable":executable,"sha256":arkret_canonical::canonical::sha256_hex(std::fs::read(&executable)?)}],
                "traces":traces,"stored":committed,"start":start,"stop":stop,"ready":event,
                "producer":source,"destination":station.service_id(),"signing_method":method,
                "pending_read":read.status().as_u16()
            });
        }
        drop(signed);
        eprintln!("Independent Ready producer proof verified");
        let policy = serde_json::to_vec(
            &json!({"host":host.service_id(),"governor":station.service_id(),"producer":source,"realm":realm,"expires_at":arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_mins(10)}),
        )?;
        std::fs::write(&host_policy, &policy)?;
        if phase == "publish" {
            ensure!(forward(&inbox, &event, false).await?.is_none());
            eprintln!("Unassigned hosting Station refused by governor");
        }
        std::fs::write(&governor_policy, &policy)?;
        if phase == "full" {
            writeln!(pipe, "complete")?;
            ensure!(child.wait()?.success());
            eprintln!("Full-length selected track reached signed Ready");
            origin.abort();
            return Ok(());
        }
        if transcript || matches!(phase.as_str(), "publish" | "resume" | "late") {
            if phase == "late" {
                tokio::time::sleep(std::time::Duration::from_secs(17)).await;
                verify_worker_timeout(&mut child, &outbox, intent.as_deref())?;
                let restart = command
                    .arg(intent.as_deref().context("missing intent")?)
                    .arg(handle.as_deref().context("missing handle")?)
                    .stdin(Stdio::null())
                    .output()?;
                ensure!(restart.status.success());
                let original = arkret_canonical::canonical_json_bytes(&event)?;
                ensure!(restart.stdout == [b"CADRA_READY=".as_slice(), &original, b"\n"].concat());
                eprintln!("Stalled completion recovered exact Ready without seed");
            } else {
                writeln!(pipe, "complete")?;
                ensure!(child.wait()?.success());
            }
            drop(pipe);
            if phase == "late" {
                await_finalization_deadline(stop.commit.committed_at).await?;
                ensure!(
                    forward_expected(&inbox, &event, false, Some((&db, &stop.commit)), false)
                        .await?
                        .is_none()
                );
                ensure!(
                    member
                        .client
                        .get(private_path.as_ref().unwrap())
                        .send()
                        .await?
                        .status()
                        == reqwest::StatusCode::NOT_FOUND
                );
                eprintln!("Late first Ready refused and Blob private");
            } else {
                let commit = if std::env::var_os("COTEST_HEAD_RACE").is_some() {
                    crate::harness::heap_future(|| {
                        race_ready(
                            &db,
                            &member,
                            &realm,
                            &inbox,
                            &event,
                            host.service_id().as_str(),
                        )
                    })
                    .await?
                } else {
                    forward(&inbox, &event, true)
                        .await?
                        .context("Ready not accepted")?
                };
                let retry = forward(&inbox, &event, true)
                    .await?
                    .context("Ready replay failed")?;
                ensure!(commit == retry && commit.event_ref == event.event_id);
                let original = mls::accepted_full_view(&member.client, &event.event_id).await?;
                ensure!(original.event == event && original.commit == commit);
                eprintln!("Governor accepted original Ready and recovered identical Commit");
                let fetched = member
                    .client
                    .get(private_path.as_ref().unwrap())
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await?;
                let view = own.snapshot_head(&stream).await?;
                let (_, pages) = garth::history_recovery::replay_with_admitted_replica(
                    &own,
                    &stream,
                    &view,
                    None,
                    garth::own_station_results::OwnStationReplica::for_stream(stream.clone()),
                )
                .await
                .context("terminal history scan")?;
                if transcript {
                    let key = arkret_mls::derive_rtc_transcript_key(&group, &text_context)?;
                    let wrong = arkret_mls::derive_rtc_recording_key(&group, &context)?;
                    ensure!(key != wrong);
                    let key = zeroize::Zeroizing::new(<[u8; 32]>::try_from(key.as_slice())?);
                    let wrong = zeroize::Zeroizing::new(<[u8; 32]>::try_from(wrong.as_slice())?);
                    let open = |kind, secret| {
                        garth::mls::content_roots::open_disclosed_service_capture(
                            kind,
                            &pages,
                            [&start, &stop, &original],
                            &fetched,
                            arkret_canonical::Timestamp::now(),
                            || Ok(secret),
                        )
                    };
                    ensure!(open(RecordingCaptureKind::Recording, key.clone()).is_err());
                    ensure!(open(RecordingCaptureKind::Transcript, wrong).is_err());
                    ensure!(
                        open(RecordingCaptureKind::Transcript, key)?.as_slice() == audio.stdout
                    );
                    eprintln!(
                        "Authorized transcript matched recognized speech; recording purpose and wrong key refused"
                    );
                } else {
                    let opened = playback(
                        &member,
                        &group,
                        [&start, &stop, &original],
                        &context,
                        &fetched,
                    )
                    .await?;
                    ensure!(opened.as_slice() == audio.stdout);
                    if phase == "resume" {
                        audit(&db, &event, true).await?;
                        eprintln!("Resume produced verified Ready after fresh Stop authorization");
                        origin.abort();
                        return Ok(());
                    }
                    use arkret_models_crypto::{
                        CallCaptureSegmentDek, CallCaptureSegmentKey, CallCaptureSegmentKeyKind,
                    };
                    let segment = arkret_mls::derive_rtc_recording_key(&group, &context)?;
                    let store = garth::MemorySecureKeyStore::default();
                    let endpoint = arkret_wire::EndpointId::Device {
                        device_id: member.device.clone(),
                    };
                    let (coordinates, retained) = {
                        let entry = CallCaptureSegmentKey {
                            item_kind: CallCaptureSegmentKeyKind::CallCaptureSegmentKey,
                            realm_id: realm.clone(),
                            call_id: call.clone(),
                            recording_id: start_payload.recording_id.clone(),
                            capture_kind: start_payload.capture_kind,
                            start_event_ref: start.event.event_id.clone(),
                            call_group_state_ref: start_payload
                                .capture_metadata
                                .key_ref
                                .as_ref()
                                .context("missing start key")?
                                .group_state_ref
                                .clone(),
                            sealed_dek_base64url: CallCaptureSegmentDek::new(<[u8; 32]>::try_from(
                                segment.as_slice(),
                            )?),
                        };
                        let vault = garth::mls::content_roots::ContentRootVault::new(
                            &store,
                            &member.actor,
                            &endpoint,
                        );
                        vault.retain_capture_segment(&entry).await?;
                        (entry.coordinates(), entry)
                    };
                    drop(segment);
                    let vault = garth::mls::content_roots::ContentRootVault::new(
                        &store,
                        &member.actor,
                        &endpoint,
                    );
                    let recovered = vault
                        .capture_segment(&coordinates)
                        .await?
                        .context("missing restored key")?;
                    let denied = garth::mls::content_roots::open_disclosed_service_recording(
                        &pages,
                        [&start, &stop, &original],
                        &fetched,
                        arkret_canonical::Timestamp::now(),
                        || Err(garth::Error::Protocol("inactive playback session".into())),
                    );
                    ensure!(
                        matches!(denied,Err(garth::Error::Protocol(reason)) if reason=="inactive playback session")
                    );
                    eprintln!("Terminal session loss denied playback despite retained segment");
                    let played = garth::mls::content_roots::open_disclosed_service_recording(
                        &pages,
                        [&start, &stop, &original],
                        &fetched,
                        arkret_canonical::Timestamp::now(),
                        || {
                            own.check_session()?;
                            Ok(zeroize::Zeroizing::new(
                                *recovered.sealed_dek_base64url.expose(),
                            ))
                        },
                    )?;
                    ensure!(played.as_slice() == audio.stdout);
                    let mut decoder = Command::new("ffmpeg")
                        .args([
                            "-nostdin",
                            "-loglevel",
                            "error",
                            "-f",
                            "ogg",
                            "-i",
                            "pipe:0",
                            "-f",
                            "s16le",
                            "-ar",
                            "48000",
                            "-ac",
                            "1",
                            "pipe:1",
                        ])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()?;
                    decoder
                        .stdin
                        .take()
                        .context("playback decoder")?
                        .write_all(&played)?;
                    let decoded = decoder.wait_with_output()?;
                    ensure!(
                        decoded.status.success() && decoded.stdout.len() == capture_samples * 2
                    );
                    if std::env::var_os("COTEST_BROWSER_PUBLISHER").is_some() {
                        // Count complete cycles with hysteresis after decryption and Opus
                        // decoding. The other live track produces only 440 cycles in a second.
                        let mut low = false;
                        let mut cycles = 0;
                        for pair in decoded.stdout.as_chunks::<2>().0 {
                            let sample = i16::from_le_bytes(*pair);
                            if sample < -500 {
                                low = true;
                            } else if low && sample > 500 {
                                cycles += 1;
                                low = false;
                            }
                        }
                        ensure!((800..=1050).contains(&cycles), "unexpected playback tone");
                        eprintln!("Decoded browser recording verified {cycles} cycles");
                    }
                    eprintln!(
                        "Terminal history and decoded {capture_samples} playback samples verified"
                    );
                    ensure!(
                        commit.committed_at
                            < stop.commit.committed_at + jiff::SignedDuration::from_secs(120)
                    );
                    eprintln!("Authorized recording decrypted and matched source bytes");
                    let selected = view
                        .value()?
                        .current_state_entries
                        .iter()
                        .find(|row| {
                            matches!(row, CurrentState::Value {
                        selector: CurrentSelector::CallRecordingArtifact { call_id, recording_id },
                        revision, ..
                    } if revision.commit_id == commit.commit_id && call_id == &call
                        && recording_id == &start_payload.recording_id)
                        })
                        .context("Ready revision absent")?;
                    use garth::own_station_results::require_playback_current;
                    require_playback_current(&own, &stream, selected).await?;
                    let mut active = member.client.clone();
                    let mut playback_session = own.clone();
                    let interactive = std::env::var_os("COTEST_INKSON_INTERACTIVE").is_some();
                    let window = if desktop {
                        let profile = job.join("inkson");
                        std::fs::create_dir_all(&profile)?;
                        let mut player =
                            Command::new(std::env::var_os("INKSON_MAIN_WINDOW").context("Inkson")?)
                                .arg(if workspace_login {
                                    "--cotest-workspace"
                                } else if interactive {
                                    "--cotest-interactive"
                                } else {
                                    "--cotest-playback"
                                })
                                .env_clear()
                                .env(
                                    "INKSON_RECORDING_PYTHON",
                                    std::env::var_os("CADRA_PYTHON").context("python")?,
                                )
                                .env(
                                    "INKSON_RECORDING_DECODER",
                                    std::env::var_os("INKSON_RECORDING_DECODER")
                                        .context("decoder")?,
                                )
                                .env(
                                    "INKSON_ASSET_DIR",
                                    std::env::var_os("INKSON_ASSET_DIR").context("assets")?,
                                )
                                .env(
                                    "SSL_CERT_FILE",
                                    station.tls_ca_path().context("station trust")?,
                                )
                                .env("INKSON_CONFIG_PATH", profile.join("config.json"))
                                .env("APPDATA", &profile)
                                .env("LOCALAPPDATA", &profile)
                                .env("USERPROFILE", &profile)
                                .env(
                                    "SystemRoot",
                                    std::env::var_os("SystemRoot").context("Windows")?,
                                )
                                .stdin(Stdio::piped())
                                .stdout(Stdio::piped())
                                .spawn()?;
                        let mut events =
                            BufReader::new(player.stdout.take().context("window output")?);
                        let input = player.stdin.as_mut().context("window input")?;
                        if workspace_login {
                            let principal = deployment
                                .controller
                                .principal
                                .as_ref()
                                .context("founding device")?;
                            write_frame(
                                input,
                                &(
                                    station.base_url().as_str(),
                                    &principal.did,
                                    &principal.device_id,
                                    &deployment.account,
                                    &retained,
                                ),
                            )?;
                            input.write_all(&*zeroize::Zeroizing::new(
                                principal.device_signing_key.to_bytes(),
                            ))?;
                            input.flush()?;
                            eprintln!("Inkson waiting for regular login click");
                            let authorize =
                                reqwest::Url::parse(&receive(&mut events, "INKSON_AUTHORIZE=")?)?;
                            let base = deployment.coauth.base_url();
                            let ca = std::fs::read(station.tls_ca_path().context("issuer trust")?)?;
                            let http = reqwest::Client::builder()
                                .no_proxy()
                                .cookie_store(true)
                                .redirect(reqwest::redirect::Policy::none())
                                .tls_backend_rustls()
                                .tls_certs_only(reqwest::Certificate::from_pem_bundle(&ca)?)
                                .timeout(std::time::Duration::from_secs(30))
                                .build()?;
                            let issuer = reqwest::Url::parse(base)?;
                            ensure!(authorize.origin() == issuer.origin());
                            let discovery: Value = http
                                .get(issuer.join("/.well-known/openid-configuration")?)
                                .send()
                                .await?
                                .error_for_status()?
                                .json()
                                .await?;
                            let endpoint = reqwest::Url::parse(
                                discovery["authorization_endpoint"]
                                    .as_str()
                                    .context("issuer authorize")?,
                            )?;
                            ensure!(authorize.path() == endpoint.path());
                            let fields: std::collections::HashMap<_, _> =
                                authorize.query_pairs().collect();
                            ensure!(
                                fields.get("client_id").map(|v| v.as_ref())
                                    == Some(deployment.oidc_client_id.as_str())
                                    && fields.get("code_challenge_method").map(|v| v.as_ref())
                                        == Some("S256")
                                    && fields.get("redirect_uri").map(|v| v.as_ref())
                                        == Some("http://127.0.0.1/auth/callback")
                            );
                            let redirect =
                            cotest_test_support::provisioning::gate::approve_local_authorization(
                                &http,
                                base,
                                &authorize,
                                Some(("alice", "1amTester!")),
                            )
                            .await?;
                            write_frame(input, &redirect)?;
                            eprintln!("Coauth approved the native PKCE request");
                            receive(&mut events, "INKSON_WORKSPACE_SESSION")?;
                            eprintln!("Inkson normal login accepted the founding Device");
                            ensure!(
                                receive(&mut events, "INKSON_WORKSPACE_SELECTED=")?
                                    == commit.commit_id.as_str()
                            );
                            eprintln!("Workspace selected exact Ready from own Station");
                            ensure!(
                                receive(&mut events, "INKSON_WORKSPACE_AUDIO=")?
                                    == arkret_canonical::sha256_hex(&played)
                            );
                            eprintln!(
                                "Workspace decoded original audio without controller playback bytes"
                            );
                        } else if interactive {
                            receive(&mut events, "INKSON_LOGIN_REQUEST")?;
                            active = crate::harness::heap_future(|| {
                                desktop_login(input, &mut events, &deployment)
                            })
                            .await?;
                            playback_session = active
                                .sdk()
                                .own_station_result_client()?
                                .context("desktop session")?;
                            require_playback_current(&playback_session, &stream, selected).await?;
                            eprintln!(
                                "Inkson login verified fresh Coauth grant and Ready revision"
                            );
                            write_frame(input, &(&stream, selected))?;
                            let selected_commit = receive(&mut events, "INKSON_PLAY_SELECTED=")?;
                            ensure!(selected_commit == commit.commit_id.as_str());
                            eprintln!("Inkson history row selected exact Ready commit");
                            let approved = active
                                .get(private_path.as_ref().unwrap())
                                .send()
                                .await?
                                .error_for_status()?
                                .bytes()
                                .await?;
                            ensure!(approved == fetched);
                            require_playback_current(&playback_session, &stream, selected).await?;
                            eprintln!("Inkson playback click authorized exact Blob");
                        }
                        if !workspace_login {
                            input.write_all(&u32::try_from(played.len())?.to_le_bytes())?;
                            input.write_all(&played)?;
                        }
                        // The device and the refresh timer run independently. A slow
                        // window startup must not discard an earlier refresh challenge.
                        let mut visible = false;
                        let mut playing = false;
                        let mut refreshed = workspace_login;
                        while !(visible && playing && refreshed) {
                            let mut line = String::new();
                            ensure!(
                                events.read_line(&mut line)? != 0,
                                "Inkson exited before playback confirmation"
                            );
                            let line = line.trim();
                            if let Some(pid) = line.strip_prefix("INKSON_MAIN_VISIBLE ") {
                                ensure!(pid.parse::<u32>()? == player.id());
                                visible = true;
                                eprintln!("Inkson native main window visible for player parent");
                            } else if let Some(position) = line.strip_prefix("WINDOW_PLAYING ") {
                                let position = position.parse::<u32>()?;
                                ensure!(position > 0);
                                playing = true;
                                eprintln!(
                                    "Inkson window visible and waveOut position advanced to {position}"
                                );
                            } else if !workspace_login && line == "INKSON_REFRESH_CURRENT" {
                                require_playback_current(&playback_session, &stream, selected)
                                    .await?;
                                player.stdin.as_mut().context("refresh")?.write_all(&[1])?;
                                refreshed = true;
                            }
                        }
                        Some((player, events))
                    } else {
                        None
                    };
                    active
                    .authorize(
                        deployment
                            .http
                            .post(format!(
                                "{}/_arkret/gate/account/session-grants/revoke",
                                deployment.coauth.base_url().trim_end_matches('/')
                            ))
                            .json(&arkret_models_kernel::account_lifecycle::SessionRevokeRequestBody {
                                target_session_grant_id: None,
                                target_device_id: workspace_login.then(||member.device.clone()),
                                all_sessions: None,
                                request_id: arkret_wire::RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64),
                            }),
                    )
                    .send()
                    .await?
                    .error_for_status()?;
                    let revoked_at = std::time::Instant::now();
                    let rejected = active.get(private_path.as_ref().unwrap()).send().await?;
                    ensure!(
                        matches!(rejected.status().as_u16(), 401 | 403),
                        "revoked blob status {}",
                        rejected.status()
                    );
                    let mut window = window;
                    if let Some((_, events)) = window.as_mut()
                        && !workspace_login
                    {
                        receive(events, "INKSON_REFRESH_CURRENT")?;
                    }
                    ensure!(
                        require_playback_current(&playback_session, &stream, selected)
                            .await
                            .is_err(),
                        "revoked terminal retained playback"
                    );
                    if let Some((mut player, mut events)) = window {
                        let stop = std::time::Instant::now();
                        if !workspace_login {
                            player.stdin.as_mut().context("refresh")?.write_all(&[0])?;
                            drop(player.stdin.take());
                        }
                        receive(&mut events, "WINDOW_STOPPED_RESET_CLOSED")?;
                        let device_stopped = revoked_at.elapsed();
                        if workspace_login {
                            ensure!(device_stopped < std::time::Duration::from_secs(9));
                            eprintln!(
                                "Workspace revocation closed playback without controller stop signal"
                            );
                            player.kill()?;
                            player.wait()?;
                        } else {
                            ensure!(player.wait()?.success());
                        }
                        eprintln!(
                            "Coauth revoke response to Inkson device close {} ms",
                            device_stopped.as_millis()
                        );
                        ensure!(
                            workspace_login || stop.elapsed() < std::time::Duration::from_secs(2)
                        );
                        eprintln!(
                            "Inkson waveOut reset, buffer released and window closed in {} ms",
                            stop.elapsed().as_millis()
                        );
                    }
                    eprintln!(
                        "Coauth revoked active session and desktop playback refresh failed closed"
                    );
                    std::fs::remove_file(&governor_policy)?;
                    ensure!(forward(&inbox, &event, false).await?.is_none());
                    std::fs::write(&governor_policy, &policy)?;
                    await_finalization_deadline(stop.commit.committed_at).await?;
                    let handle = handle.context("no restart handle")?;
                    let restore = |digest: &str| -> Result<std::process::Output> {
                        Ok(
                            Command::new(std::env::var_os("CADRA_WORKER").context("worker")?)
                                .env_clear()
                                .env(
                                    "SystemRoot",
                                    std::env::var_os("SystemRoot").unwrap_or_default(),
                                )
                                .env("CADRA_OUTBOX", &outbox)
                                .arg(intent.as_deref().context("missing intent")?)
                                .arg(digest)
                                .output()?,
                        )
                    };
                    let missing = restore(&"0".repeat(64))?;
                    ensure!(!missing.status.success() && missing.stdout.is_empty());
                    let restarted = if systemd {
                        unit("restore")?.output()?
                    } else {
                        restore(&handle)?
                    };
                    ensure!(restarted.status.success());
                    let replayed: Event = serde_json::from_str(
                        std::str::from_utf8(&restarted.stdout)?
                            .trim()
                            .strip_prefix("CADRA_READY=")
                            .context("no restart event")?,
                    )?;
                    ensure!(replayed == event);
                    if desktop {
                        let restored = if systemd {
                            unit("restore")?.output()?
                        } else {
                            command
                                .env_remove("CADRA_PROTECTED_KEY")
                                .stdin(Stdio::null())
                                .output()?
                        };
                        ensure!(restored.status.success() && restored.stdout == restarted.stdout);
                        eprintln!(
                            "Supervisor recovered identical signed Ready from disk without the service key"
                        );
                    }
                    eprintln!("Cadra restarted without keys and restored exact signed Ready");
                    let recovered = forward(&inbox, &replayed, true)
                        .await?
                        .context("lost receipt after deadline")?;
                    ensure!(recovered == commit);
                    eprintln!(
                        "Exact Ready recovered after deadline, host revocation blocked recovery"
                    );
                }
            }
            audit(&db, &event, transcript || phase == "publish").await?;
            origin.abort();
            return Ok(());
        }
        held = Some(event);
    }
    let revoke = owner_event(
        &member,
        &realm,
        EventKind::CapabilityRevoke,
        json!({"grant_id":initiator,"expected_commit_id":grant.commit.commit_id}),
    )
    .await?;
    verify_owned_originals(&member, &[&revoke]).await?;
    if let Some(destination) = proof {
        destination["revocation"] = json!(revoke);
    }
    if let Some(event) = held {
        ensure!(forward(&inbox, &event, false).await?.is_none());
        audit(&db, &event, false).await?;
        eprintln!("Governor refused pre-signed Ready after revocation");
    }
    if let Some(path) = private_path {
        let read = member.client.get(&path).send().await?;
        ensure!(
            read.status() == reqwest::StatusCode::NOT_FOUND,
            "revoked capture read returned {}",
            read.status()
        );
        eprintln!(
            "Pending and revoked reads withheld, original Ready preserved in typed forward request"
        );
    }
    if during {
        writeln!(pipe, "revoked")?;
    } else {
        writeln!(pipe, "{}", json!(revoke))?;
    }
    drop(pipe);
    ensure!(
        child.wait()?.success(),
        "post-revocation retry was not refused"
    );
    if during {
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut pg=postgres::Client::connect(&db,postgres::NoTls)?;
            let row=pg.query_one("SELECT (SELECT count(*) FROM capture_blob_commits),(SELECT count(*) FROM capture_blob_attempts WHERE attempt_id IS NOT NULL OR reserved_bytes<>0),(SELECT count(*) FROM blobs WHERE capture_bytes IS NOT NULL)",&[])?;
            ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(0,0,0));
            Ok(())
        }).await??;
        eprintln!("In-flight revocation refused commit and retry, released reservation");
    } else {
        eprintln!("Single charge and post-upload revocation verified");
    }
    owner_event(&member,&realm,EventKind::CallState,json!({
        "call_id":call,"roster_delta":{"operation":"leave","actor_id":member.actor,
        "endpoint":{"kind":"device","device_id":member.device},"expected_commit_id":join.commit.commit_id}
    })).await?;
    match own.snapshot_head(&stream).await {
        Ok(after) => ensure!(!after.value()?.current_state_entries.iter().any(|entry|matches!(entry,CurrentState::Value{selector:CurrentSelector::MlsGroup{scope_ref},..} if scope_ref==&scope))),
        Err(arkret_http_client::Error::Api { status: 503, error, .. }) => ensure!(
            error.error_code() == Some(arkret_wire::ErrorCode::TemporarilyUnavailable)
                && error.recovery_class == arkret_wire::RecoveryClass::RetryExactBackoff
                && error.extensions.get("reason_code").and_then(serde_json::Value::as_str)
                    == Some("realm_state_snapshot_unavailable"),
            "unexpected snapshot Problem after leave: {error}"
        ),
        Err(err) => return Err(err.into()),
    }
    eprintln!("Call MLS current withheld after leave");
    origin.abort();
    Ok(())
}
