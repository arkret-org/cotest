//! Production Station and issuer processes. The independent producer has no
//! access to their configuration, databases, assertion keys or login sessions.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload;
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextServiceVisibility, PlaintextVisibleService, PlaintextVisibleServicesPayload,
};
use salvo::conn::rustls::{Keycert, RustlsConfig};
use salvo::conn::{Listener, TcpListener};
use salvo::prelude::{Router, Server};

use super::*;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::actual_agent_deployment_configured;
use crate::scenarios::peer_semantic_union_live::realm_business_footprint;

#[derive(Clone)]
struct Document(Value);
#[salvo::handler]
impl Document {
    async fn handle(&self, res: &mut salvo::Response) {
        res.render(salvo::prelude::Json(self.0.clone()));
    }
}

// Cotest owns the test login and Device. Inkson receives the actual browser callback.
// A new cookie jar and a new DPoP holder prevent reuse of the onboarding session.
fn write_frame(input: &mut impl Write, value: &impl serde::Serialize) -> Result<()> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(value)?);
    input.write_all(&u32::try_from(bytes.len())?.to_le_bytes())?;
    input.write_all(&bytes)?;
    input.flush()?;
    Ok(())
}

async fn desktop_login(
    input: &mut std::process::ChildStdin,
    events: &mut BufReader<std::process::ChildStdout>,
    deployment: &crate::scenarios::agent_runtime_live::coauth_session_evidence::ActualAgentDeployment,
) -> Result<crate::harness::TestActorClient> {
    use arkret_models_kernel::session_grants::SessionGrantResponseBody;
    use cotest_test_support::provisioning::{self, FoundingDeviceKey};
    let ca = std::fs::read(deployment.station.tls_ca_path().context("login CA")?)?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_rustls()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(&ca)?)
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let base = deployment.coauth.base_url();
    let principal = deployment
        .controller
        .principal
        .as_ref()
        .context("founding Device")?;
    provisioning::coauth_account::login(&http, base, "alice", "1amTester!")
        .await
        .map_err(|_| anyhow::anyhow!("local Coauth login failed"))?;
    let authorization = provisioning::gate::authorize_with_callback(
        &http,
        base,
        &deployment.oidc_client_id,
        |redirect, state| {
            write_frame(input, &(redirect, state))?;
            let mut line = String::new();
            loop {
                line.clear();
                ensure!(events.read_line(&mut line)? > 0, "browser closed");
                if line.trim() == "INKSON_CALLBACK_OK" {
                    break;
                }
            }
            eprintln!("Inkson system browser returned exact Coauth redirect");
            Ok(())
        },
    )
    .await?;
    let holder = FoundingDeviceKey::generate("inkson-replay")?;
    let handoff = provisioning::create_returning_account_handoff(
        &http,
        base,
        deployment.station.service_id().as_str(),
        &authorization,
        holder.clone(),
        &principal.core_id,
        &principal.did,
    )
    .await?;
    let jkt = arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
        holder.canonical_public_jwk()?.as_bytes(),
    ));
    let body = cotest_test_support::wire::human_session_grant_request(json!({
        "principal_did": principal.did, "account_id": deployment.account, "device_id": principal.device_id,
        "holder_jkt": jkt, "account_subject": handoff.account_subject, "account_handoff_grant": handoff.account_handoff_grant,
        "handoff_expires_at": handoff.expires_at, "device_signing_seed_b64url": arkret_canonical::base64url_encode(principal.device_signing_key.to_bytes())
    }))?;
    let url = format!(
        "{}/_arkret/gate/account/session-grants",
        base.trim_end_matches('/')
    );
    let key = holder.signing_key();
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("POST", &url)
            .access_token(&handoff.account_handoff_grant),
        &key,
    )?;
    let issued: SessionGrantResponseBody = http
        .post(url)
        .header(
            "Authorization",
            format!("DPoP {}", handoff.account_handoff_grant),
        )
        .header("DPoP", proof.proof_jwt)
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        issued.account_id == deployment.account
            && issued.device_id.as_ref() == Some(&principal.device_id)
    );
    ensure!(issued.session_public_key.thumbprint_sha256()? == jkt);
    let state = garth::SessionGrantState {
        account_id: issued.account_id.clone(),
        device_id: issued.device_id.clone(),
        grant_ref: issued.grant_ref(),
        session_grant: issued.session_grant.clone(),
        expires_at: issued.expires_at,
        audience_id: issued.audience_id.clone(),
        granted_scope: issued.granted_scope.clone(),
        session_public_key: issued.session_public_key.as_str().to_owned(),
        dpop_jkt: jkt,
        pending_refresh: None,
    };
    let client = deployment.station.actor_client(
        principal.did.as_str(),
        principal.device_id.as_str(),
        crate::harness::ClientSession::Canonical {
            grant: issued.session_grant.into_string(),
            signing_key: std::sync::Arc::new(key),
        },
        Some(principal.clone()),
    )?;
    deployment
        .station
        .bind_issued_device_session(client, state, base)
        .await
}

pub async fn run() -> Result<()> {
    crate::harness::heap_future(run_owned).await
}

async fn run_owned() -> Result<()> {
    let binary = std::env::var_os("CADRA_TEST_BINARY").context("Cadra test executable required")?;
    let phase = std::env::var("COTEST_CAPTURE_PHASE").unwrap_or_else(|_| "publish".to_owned());
    ensure!(matches!(
        phase.as_str(),
        "transcript" | "publish" | "after" | "during" | "late" | "lease" | "rekey"
    ));
    let transcript = phase == "transcript";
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
    let deployment = actual_agent_deployment_configured(
        "cadra-upload",
        false,
        None,
        &[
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
        ],
    )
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
    let (cert, tls_key) = station.native_test_tls_identity_paths()?;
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
    let mut port = crate::harness::reserve_port()?;
    let address = format!("127.0.0.1:{}", port.port());
    let did = arkret_wire::Did::new(format!("did:web:127.0.0.1%3A{}", port.port()))?;
    let source = arkret_wire::project_did_to_core_id(&did)?;
    ensure!(&source != station.service_id());
    port.release();
    let acceptor = TcpListener::new(address.clone())
        .rustls(RustlsConfig::new(
            Keycert::new()
                .cert_from_path(cert)?
                .key_from_path(tls_key)?,
        ))
        .try_bind()
        .await?;
    let during = phase == "during";
    let desktop =
        cfg!(windows) && phase == "publish" && std::env::var_os("CADRA_DEPLOYED").is_some();
    let job = private.path().canonicalize()?.join("job");
    std::fs::create_dir(&job)?;
    let outbox = job.join("outbox");
    std::fs::create_dir(&outbox)?;
    let product = matches!(
        phase.as_str(),
        "transcript" | "publish" | "late" | "lease" | "rekey"
    );
    let systemd = desktop && std::env::var_os("COTEST_CADRA_UNIT").is_some();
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
                .arg(did.as_str())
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
            .env("CADRA_DID", did.as_str())
            .env("CADRA_FOCUS", "recording-focus")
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
        let mut cmd = Command::new(binary);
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
    let mut child = command
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_default(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = BufReader::new(child.stdout.take().context("Cadra stdout")?);
    if product && !desktop {
        child
            .stdin
            .as_mut()
            .context("key pipe")?
            .write_all(&*seed)?;
    }
    if systemd {
        let uid = receive(&mut output, "CADRA_SERVICE_UID=")?.parse::<u32>()?;
        ensure!(uid != 0);
        eprintln!("Cadra isolated service UID {uid}");
    }
    let public = loop {
        let mut line = String::new();
        ensure!(
            output.read_line(&mut line)? != 0,
            "Cadra did not produce an assertion key"
        );
        if let Some((_, value)) = line.split_once("CADRA_PUBLIC=") {
            break value.trim().to_owned();
        }
    };
    let method = format!("{did}#capture");
    let doc = Document(
        json!({"id":did,"verificationMethod":[{"id":method,"type":"Multikey","controller":did,"publicKeyMultibase":public}],"assertionMethod":[method]}),
    );
    let origin = tokio::spawn(async move {
        Server::new(acceptor)
            .serve(Router::with_path(".well-known/did.json").get(doc))
            .await;
    });
    let mut pipe = child.stdin.take().context("Cadra stdin")?;
    writeln!(pipe, "go")?;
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
    receive(&mut output, "CADRA_WAITING")?;
    let db = station
        .owned_database_url()
        .context("owned Station database")?
        .to_owned();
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
    let visible = PlaintextVisibleServicesPayload::new(vec![PlaintextVisibleService::new(
        source.clone(),
        "media",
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
    )]);
    owner_event(
        &member,
        &realm,
        EventKind::RealmPlaintextVisibleServices,
        visible.to_value()?,
    )
    .await
    .context("publish exact plaintext visibility")?;
    let footprint = realm_business_footprint(&db, realm.as_str()).await?;
    let current: RealmPolicyBundlePayload = serde_json::from_value(
        footprint["realm_policy_bundle_current_states"][0]["value"].clone(),
    )?;
    let mut bundle = current.restate(current.policy_revision + 1);
    bundle.media_service_decryption_allowed = Some(true);
    owner_event(
        &member,
        &realm,
        EventKind::RealmPolicyBundle,
        serde_json::to_value(bundle)?,
    )
    .await
    .context("publish Realm capture policy")?;
    let grant = grant_start(&member, &realm, transcript)
        .await
        .context("publish recording capability")?;
    ensure!(grant.event.kind == EventKind::CapabilityGrant);
    eprintln!(
        "Realm policy, exact service visibility and recording grant committed. No media capture claimed."
    );
    let base = format!("https://{address}");
    let initiator = GrantId::from_event_id(&grant.event.event_id);
    let descriptor_payload = json!({"value":{"service_id":source,"recording_supported":true,"transcription_supported":transcript,
        "foci":[{"focus_id":"recording-focus","focus_kind":"livekit","token_endpoint":format!("{}/token",base),"connect_url":base.replace("https:","wss:")} ]}});
    owner_event(
        &member,
        &realm,
        EventKind::RealmMediaService,
        descriptor_payload.clone(),
    )
    .await?;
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
    let track = if matches!(phase.as_str(), "transcript" | "publish" | "lease" | "rekey") {
        let mut cmd = if cfg!(windows) {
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
            .arg(std::env::var("COLAND_LEASE_CONTROL")?);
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

    let start = submit(&member, &start_event).await?;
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
                    segment_bytes: 1024,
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
                    segment_bytes: 1024,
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
            focus_id: "recording-focus".into(),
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
    let deadline = start.commit.committed_at + jiff::SignedDuration::from_secs(30);
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let fresh = own.snapshot_head(&stream).await?;
    let snapshot = fresh.value()?;
    snapshot.require_full_recovery()?;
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
    let audio = if let Some(mut peer) = track {
        let mut control = peer.stdin.take().context("recorder control")?;
        let mut frames = BufReader::new(peer.stdout.take().context("recorder output")?);
        let lease = station_lease(&lease_dir, &start, &source).await?;
        ensure!(
            lease["issuer"] == live_key
                && lease["start"] == json!(start.event.event_id)
                && lease["cut"] == json!(start.commit.commit_id)
                && lease["service"] == json!(source)
                && lease["until"]
                    .as_i64()
                    .is_some_and(|at| at <= deadline.as_second()
                        && at > arkret_canonical::Timestamp::now().as_second()),
            "governor refused the admitted recording lease"
        );
        eprintln!("Governor issued scoped subscriber lease at original Start");
        writeln!(
            control,
            "{}",
            if let Some(sample) = speech {
                json!([lease, live_secret, sample])
            } else {
                json!([lease, live_secret])
            }
        )?;
        let mut seq = 0;
        let mut revoked = false;
        let mut line = String::new();
        loop {
            line.clear();
            ensure!(frames.read_line(&mut line)? > 0, "recorder disconnected");
            if line.starts_with("PCM=") || line.trim() == "EVICTED_DENIED" {
                break;
            }
            let Some(request) = line.strip_prefix("CHECK ") else {
                continue;
            };
            let (number, count) = request
                .trim()
                .split_once(' ')
                .context("malformed recorder gate")?;
            ensure!(
                !revoked
                    && number.parse::<usize>()? == seq
                    && seq <= if transcript { 512 } else { 128 }
            );
            let samples = count.parse::<usize>()?;
            ensure!(samples <= if transcript { 192000 } else { 12000 });
            if phase == "rekey" && samples > 0 {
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
                mls_group_state_material: Some(material.clone()),
                approval_signatures: None,

                recovery_source: None,
                commit_event: next_event.clone(),
                welcomes: Vec::new(),
                idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
            },
        );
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
                let next = mls::accepted_full_view(&member.client, &next_event.event_id).await?;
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
                let revoked_grant = owner_event(
                    &member,
                    &realm,
                    EventKind::CapabilityRevoke,
                    json!({"grant_id":initiator,"expected_commit_id":grant.commit.commit_id}),
                )
                .await?;
                verify_owned_originals(&member, &[&revoked_grant]).await?;
                revoked = true;
            }
            let live = own.snapshot_head(&stream).await?;
            let active = live
                .value()?
                .visible_stream_heads
                .iter()
                .any(|h| h.stream_ref == stream && h.commit_id == start.commit.commit_id);
            if revoked {
                ensure!(!active);
                writeln!(control, "deny")?;
                ensure!(
                    station_lease(&lease_dir, &start, &source).await?.is_null(),
                    "stale source received new lease"
                );
                eprintln!("Governor refused renewal at stale Start");
            } else {
                ensure!(
                    active
                        && mls_current(live.value()?, &scope)? == value
                        && arkret_canonical::Timestamp::now() < deadline
                );
                writeln!(control, "allow {seq}")?;
            }
            seq += 1;
        }
        drop(control);
        ensure!(peer.wait()?.success());
        if matches!(phase.as_str(), "lease" | "rekey") {
            ensure!(revoked && line.trim() == "EVICTED_DENIED");
            eprintln!("SFU evicted old subscriber and confirmed absence");
            writeln!(pipe, "abort")?;
            ensure!(child.wait()?.success());
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut pg=postgres::Client::connect(&db,postgres::NoTls)?;
                let row=pg.query_one("SELECT (SELECT count(*) FROM capture_blob_commits),(SELECT count(*) FROM capture_blob_attempts WHERE reserved_bytes<>0),(SELECT count(*) FROM blobs WHERE capture_bytes IS NOT NULL)",&[])?;
                ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(0,0,0));
                Ok(())
            }).await??;
            origin.abort();
            eprintln!("Revoked recorder released no samples, reservation or Blob");
            return Ok(());
        }
        ensure!(!revoked && seq >= 3);
        let data = line
            .trim()
            .strip_prefix("PCM=")
            .context("missing subscriber audio")?;
        let samples = arkret::base64url_decode(data.as_bytes())?;
        ensure!(
            samples.len() == if transcript { 384000 } else { 24000 }
                && samples
                    .chunks_exact(2)
                    .any(|v| i16::from_le_bytes([v[0], v[1]]) > 500)
        );
        if transcript {
            let mut engine = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    "../cadra/recorder/windows_transcribe.ps1",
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
            eprintln!("LiveKit subscriber captured 12000 samples of the selected audio track");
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
            encoder
                .stdin
                .take()
                .context("encoder input")?
                .write_all(&samples)?;
            encoder.wait_with_output()?
        }
    } else {
        Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=0.25:sample_rate=48000",
                "-c:a",
                "libopus",
                "-f",
                "ogg",
                "pipe:1",
            ])
            .output()?
    };
    ensure!(audio.status.success() && (transcript || audio.stdout.starts_with(b"OggS")));
    {
        let secret = if transcript {
            arkret_mls::derive_rtc_transcript_key(&group, &text_context)?
        } else {
            arkret_mls::derive_rtc_recording_key(&group, &context)?
        };
        ensure!(secret.len() == 32 && arkret_canonical::Timestamp::now() < deadline);
        writeln!(
            pipe,
            "{}",
            if transcript {
                json!([start, text_context, deadline, audio.stdout.len(), 4000])
            } else if product {
                json!([start, context, deadline, audio.stdout.len(), 250])
            } else {
                json!([start, context, deadline, audio.stdout.len()])
            }
        )?;
        pipe.write_all(&secret)?;
        pipe.write_all(&audio.stdout)?;
    }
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
            (phase == "publish").then_some(digest)
        } else {
            None
        };
        let blob = receive(&mut output, "CADRA_RECEIPT=")?;
        if let Some(intent) = intent {
            if systemd {
                ensure!(unit("crash")?.arg(&intent).status()?.success());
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
                    command.env("CADRA_RESUME_INTENT", &intent);
                }
            }
            child = command.spawn()?;
            pipe = child.stdin.take().context("resume stdin")?;
            output = BufReader::new(child.stdout.take().context("resume stdout")?);
            if !desktop {
                pipe.write_all(&*seed)?;
            }
            ensure!(receive(&mut output, "CADRA_PUBLIC=")? == public);
            writeln!(pipe, "go")?;
            receive(&mut output, "CADRA_WAITING")?;
            let live = own.snapshot_head(&stream).await?;
            ensure!(
                live.value()?
                    .visible_stream_heads
                    .iter()
                    .any(|h| h.stream_ref == stream && h.commit_id == stop.commit.commit_id)
            );
            writeln!(pipe, "{}", json!(stop.commit.commit_id))?;
            ensure!(receive(&mut output, "CADRA_INTENT=")? == intent);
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
        let id = start.event.event_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<()> {
        let mut pg=postgres::Client::connect(&db_check,postgres::NoTls)?;
        let row=pg.query_one("SELECT count(*),bool_and(u.charged_bytes=u.size_bytes AND u.size_bytes=octet_length(b.capture_bytes) AND b.id='ak:blob:sha256:'||encode(sha256(b.capture_bytes),'hex') AND u.blob_ref=$2) FROM capture_blob_commits u JOIN blobs b ON b.id=u.blob_ref WHERE u.start_event_id=$1", &[&id,&blob])?;
        ensure!(row.get::<_,i64>(0)==1 && row.get::<_,bool>(1));
        Ok(())
    }).await??;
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
                vec![],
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
        if transcript || phase == "publish" || phase == "late" {
            writeln!(pipe, "complete")?;
            drop(pipe);
            ensure!(child.wait()?.success());
            if phase == "late" {
                let limit = stop.commit.committed_at + jiff::SignedDuration::from_secs(120);
                if let Ok(wait) =
                    std::time::Duration::try_from(limit - arkret_canonical::Timestamp::now())
                {
                    tokio::time::sleep(wait).await;
                }
                ensure!(arkret_canonical::Timestamp::now() >= limit);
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
                    ensure!(decoded.status.success() && decoded.stdout.len() == 24000);
                    eprintln!("Terminal history and decoded 12000 playback samples verified");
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
                            ensure!(events.read_line(&mut line)? != 0, "Inkson exited before playback confirmation");
                            let line = line.trim();
                            if let Some(pid) = line.strip_prefix("INKSON_MAIN_VISIBLE ") {
                                ensure!(pid.parse::<u32>()? == player.id());
                                visible = true;
                                eprintln!("Inkson native main window visible for player parent");
                            } else if let Some(position) = line.strip_prefix("WINDOW_PLAYING ") {
                                let position = position.parse::<u32>()?;
                                ensure!(position > 0);
                                playing = true;
                                eprintln!("Inkson window visible and waveOut position advanced to {position}");
                            } else if !workspace_login && line == "INKSON_REFRESH_CURRENT" {
                                require_playback_current(&playback_session, &stream, selected).await?;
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
                    let limit = stop.commit.committed_at + jiff::SignedDuration::from_secs(120);
                    if let Ok(wait) =
                        std::time::Duration::try_from(limit - arkret_canonical::Timestamp::now())
                    {
                        tokio::time::sleep(wait).await;
                    }
                    ensure!(arkret_canonical::Timestamp::now() >= limit);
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
        Err(err) => ensure!(err.to_string().contains("realm_state_snapshot_unavailable"),"unexpected snapshot refusal after leave: {err}"),
    }
    eprintln!("Call MLS current withheld after leave");
    origin.abort();
    Ok(())
}

// The test owns this disposable database. Hold one Realm authority row until both
// writers have built candidates on the same head. Never change Station data.
async fn race_ready(
    database: &str,
    member: &Member,
    realm: &RealmId,
    inbox: &std::path::Path,
    event: &Event,
    host: &str,
) -> Result<arkret_wire::StreamCommit> {
    let (start_tx, start_rx) = tokio::sync::oneshot::channel();
    let (next_tx, next_rx) = tokio::sync::oneshot::channel();
    let database = database.to_owned();
    let realm_id = realm.to_string();
    let host_id = host.to_owned();
    let guard = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut pg = postgres::Client::connect(&database, postgres::NoTls)?;
        let count = "SELECT count(*) FROM federation_signature_nonces WHERE source_service_id=$1";
        let before: i64 = pg.query_one(count, &[&host_id])?.get(0);
        let mut lock = pg.transaction()?;
        lock.batch_execute(
            "SET LOCAL lock_timeout='3s'; SET LOCAL idle_in_transaction_session_timeout='20s'",
        )?;
        lock.query_one(
            "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE",
            &[&realm_id],
        )?;
        start_tx
            .send(())
            .map_err(|_| anyhow::anyhow!("writer closed"))?;
        for (minimum, signal) in [(1, Some(next_tx)), (2, None)] {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
            let mut queued_since = None;
            loop {
                lock.simple_query("SELECT pg_stat_clear_snapshot()")?;
                // Other background jobs also lock Realm rows. Count only this
                // lock chain and wait for the authenticated host submission.
                let waiting: i64 = lock
                    .query_one(
                        "WITH RECURSIVE blocked(pid) AS (
                        SELECT pg_backend_pid()
                        UNION
                        SELECT a.pid FROM pg_stat_activity a JOIN blocked b
                        ON b.pid=ANY(pg_blocking_pids(a.pid))
                        WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                        AND a.state='active' AND a.query ILIKE '%realm_authorities%FOR UPDATE%'
                    ) SELECT count(*)-1 FROM blocked",
                        &[],
                    )?
                    .get(0);
                let authenticated = minimum == 1
                    || lock.query_one(count, &[&host_id])?.get::<_, i64>(0) == before + 1;
                if waiting >= minimum && authenticated {
                    // The authorization cut and the final write can issue
                    // different SELECTs. Require a sustained queue, independent
                    // of the selected columns and of transient background work.
                    if queued_since
                        .get_or_insert_with(std::time::Instant::now)
                        .elapsed()
                        >= std::time::Duration::from_millis(300)
                    {
                        break;
                    }
                } else {
                    queued_since = None;
                }
                ensure!(
                    std::time::Instant::now() < until,
                    "writer {minimum} did not queue on authority"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if let Some(tx) = signal {
                tx.send(()).map_err(|_| anyhow::anyhow!("Ready closed"))?;
            }
        }
        eprintln!("Two actual Realm authority writers queued, releasing row lock");
        lock.rollback()?;
        Ok((before, database, host_id))
    });
    let owner = async {
        start_rx.await?;
        owner_event(
            member,
            realm,
            EventKind::CallCreate,
            json!({"initial_state":"ringing"}),
        )
        .await
    };
    let ready = async {
        next_rx.await?;
        forward_expected(inbox, event, true, None, true)
            .await?
            .context("retry not accepted")
    };
    let (locked, winner, accepted) = tokio::join!(guard, owner, ready);
    let (before, db, source) = locked??;
    let winner = winner?;
    let accepted = accepted?;
    ensure!(
        winner.commit.stream_ref == accepted.stream_ref
            && winner.commit.stream_position + 1 == accepted.stream_position
            && accepted.event_ref == event.event_id
    );
    let after = tokio::task::spawn_blocking(move || -> Result<i64> {
        let mut pg = postgres::Client::connect(&db, postgres::NoTls)?;
        Ok(pg
            .query_one(
                "SELECT count(*) FROM federation_signature_nonces WHERE source_service_id=$1",
                &[&source],
            )?
            .get(0))
    })
    .await??;
    ensure!(
        after == before + 2,
        "expected two fresh host nonces, got {}",
        after - before
    );
    eprintln!(
        "Stream race verified, winner position {}, Ready position {}, two fresh nonces",
        winner.commit.stream_position, accepted.stream_position
    );
    Ok(accepted)
}

async fn forward(
    inbox: &std::path::Path,
    event: &Event,
    expect_accept: bool,
) -> Result<Option<arkret_wire::StreamCommit>> {
    forward_expected(inbox, event, expect_accept, None, false).await
}

async fn forward_expected(
    inbox: &std::path::Path,
    event: &Event,
    expect_accept: bool,
    expired: Option<(&str, &arkret_wire::StreamCommit)>,
    require_retry: bool,
) -> Result<Option<arkret_wire::StreamCommit>> {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitResponseBody;
    let input = inbox.join("ready.json");
    let output = inbox.join("result.json");
    let staging = inbox.join("ready.tmp");
    std::fs::write(&staging, arkret_canonical::canonical_json_bytes(event)?)?;
    std::fs::rename(staging, &input)?;
    for _ in 0..900 {
        if output.is_file() {
            let result: Value = serde_json::from_slice(&std::fs::read(&output)?)?;
            std::fs::remove_file(&input)?;
            std::fs::remove_file(&output)?;
            ensure!(
                result["event_id"] == json!(event.event_id),
                "host did not forward: {result}"
            );
            let status = result["status"].as_u64().context("missing status")?;
            if require_retry {
                let attempts = result["transient_attempts"]
                    .as_array()
                    .with_context(|| format!("missing transient attempts, final HTTP {status}"))?;
                ensure!(
                    attempts.len() == 1 && status == 200,
                    "expected one retry, got {attempts:?} then {status}"
                );
                let first = &attempts[0];
                ensure!(
                    first["status"] == 503
                        && first["code"] == "temporarily_unavailable"
                        && first["stream_head_advanced"] == true
                        && first["delay_ms"].as_u64().is_some_and(|m| m >= 100)
                );
                ensure!(first["body_sha256"].as_str().is_some_and(|v| v.len() == 64));
                eprintln!(
                    "Ready stream head advanced 503, original request SHA256 {}, delay {} ms, subsequent HTTP 200",
                    first["body_sha256"], first["delay_ms"]
                );
            }
            let answer = result["response"].clone();
            if let Some((database, stop)) = expired {
                let detail = answer["detail"].as_str().unwrap_or_default();
                eprintln!(
                    "Late first Ready HTTP {status} {detail}, previous attempts {}",
                    result["transient_attempts"]
                );
                ensure!(status == 409);
                if detail != "Capture finalization window closed" {
                    ensure!(
                        matches!(
                            detail,
                            "Capture result revision changed" | "capture result no longer pending"
                        ),
                        "unexpected late Ready error {detail}"
                    );
                    // The deadline worker can win the race. A stale revision is
                    // evidence only with the governing timeout for this exact Stop.
                    let database = database.to_owned();
                    let stop = stop.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut pg=postgres::Client::connect(&database,postgres::NoTls)?;
                        let row=pg.query_one("SELECT c.commit_json,e.envelope FROM stream_commits c
                            JOIN canonical_events e ON e.pk=c.event_pk WHERE e.state='committed'
                            AND e.envelope->'payload'->'recording_transition'->'timeout_basis'->>'stopped_state_commit_id'=$1",
                            &[&stop.commit_id.to_string()])?;
                        let close:arkret_wire::StreamCommit=serde_json::from_value(row.get(0))?;
                        let terminal:Event=serde_json::from_value(row.get(1))?;
                        ensure!(close.event_ref==terminal.event_id && close.stream_ref==stop.stream_ref
                            && close.committed_at>=stop.committed_at+jiff::SignedDuration::from_secs(120)
                            && terminal.kind==EventKind::CallState
                            && terminal.payload["recording_transition"]["to"]=="failed");
                        eprintln!("Verified governing timeout for the same Stop at position {}",close.stream_position);
                        Ok(())
                    }).await??;
                }
            }
            if let Ok(PeerAuthoritySubmitResponseBody::AuthorityForward(outcome)) =
                serde_json::from_value(answer.clone())
            {
                outcome.response_body.validate_shape()?;
                let arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::Ordinary(reply)=outcome.response_body else {anyhow::bail!("wrong Ready outcome family")};
                match reply {
                    arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } => {
                        ensure!(expect_accept && status == 200);
                        return Ok(Some(commit));
                    }
                    arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => {
                        eprintln!("Ready rejected {reason_code}");
                        ensure!(!expect_accept);
                        return Ok(None);
                    }
                }
            }
            eprintln!(
                "Station response {status} code={} detail={}",
                answer["code"], answer["detail"]
            );
            ensure!(
                !expect_accept && matches!(status, 403 | 409),
                "unexpected Ready response {status}"
            );
            return Ok(None);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    anyhow::bail!("host did not finish forwarding")
}

async fn playback(
    member: &Member,
    group: &ArkretMlsGroup,
    history: [&CommittedEventFullView; 3],
    context: &CallRecordingEncryptionContext,
    ciphertext: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use arkret_models_identity::signer_key_operations::{
        HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
        SignerKeysQueryRequestBody,
    };
    use arkret_models_kernel::authority_commit::{
        CallServiceHistoricalSignerFact, CallServiceHistoricalSignerFactKind,
    };
    use arkret_signatures::PublicKeyMaterial;
    let originals = &history;
    let mut entropy = [0; 32];
    getrandom::fill(&mut entropy)?;
    let request = arkret_wire::RealmAuthorityBundleRequestBody {
        realm_id: originals
            .first()
            .context("originals absent")?
            .commit
            .require_realm_id()?
            .clone(),
        nonce: Base64UrlString::new(arkret_canonical::base64url_encode(entropy))
            .map_err(anyhow::Error::msg)?,
    };
    let http = member.client.sdk();
    let bundle = http.realm_authority_bundle(&request).await?;
    let commits: Vec<_> = originals.iter().map(|full| &full.commit).collect();
    let keys = garth::fetch_historical_station_keys_for_commits(&http, &bundle, &commits)
        .await
        .context("resolve the original Station receipts at their signing coordinates")?;
    let authority = arkret_identity::verify_realm_authority_bundle(
        &bundle,
        &arkret_identity::RealmAuthorityFreshness::new(
            arkret_canonical::Timestamp::now(),
            request.nonce,
        ),
        &keys,
    )?;

    for original in history {
        VerifiedStreamCommit::verify(original.commit.clone(), &authority, &keys)?;
    }
    let ready = history[2];
    let event = &ready.event;
    let proof = event
        .producer_proof
        .as_ref()
        .context("missing Ready proof")?;
    let actor = event.actual_signer().clone();
    let reference = arkret_wire::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: ready.commit.commit_id.clone(),
        stream_ref: ready.commit.stream_ref.clone(),
        stream_position: ready.commit.stream_position,
    };
    let target =
        arkret_models_identity::HistoricalTargetRef::for_stream(&reference, &event.stream_ref()?)?;
    let request = SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: vec![],
        request_id: arkret_wire::RequestId::new(arkret_identifiers::new_prefixed_uuid7(
            "ak:request:",
        ))
        .map_err(anyhow::Error::msg)?,
        stream_ref: ready.commit.stream_ref.clone(),
        recipient_account_id: member.actor.as_account_id().cloned(),
        recipient_actor_id: None,
        queries: vec![SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::Service {
                actor: actor.clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: target,
            },
        }],
    };
    let own = http
        .own_station_result_client()?
        .context("recipient session")?;
    let outcome = own.signer_keys_query(&request).await?.into_value()?;
    outcome.validate_for_request(&request)?;
    let [
        SignerKeyResolution::HistoricalCallServiceResolved {
            key, accepted_at, ..
        },
    ] = outcome.resolutions.as_slice()
    else {
        anyhow::bail!("missing exact Service signer history");
    };
    let fact = CallServiceHistoricalSignerFact {
        kind: CallServiceHistoricalSignerFactKind::CallService,
        event_id: event.event_id.clone(),
        actor,
        verification_method: proof.verification_method.clone(),
        key: key.clone(),
        accepted_at: *accepted_at,
    };
    let service = arkret_canonical::base64url_decode(key.public_key_base64url.as_str())?;
    let key = arkret_mls::derive_rtc_recording_key(group, context)?;
    let segment = zeroize::Zeroizing::new(<[u8; 32]>::try_from(key.as_slice())?);
    own.check_session()?;
    Ok(garth::mls::content_roots::open_service_recording(
        history,
        |_| Ok(fact),
        ciphertext,
        arkret_canonical::Timestamp::now(),
        |row| {
            Ok(PublicKeyMaterial::Ed25519Raw {
                bytes: if row.commit.commit_id == ready.commit.commit_id {
                    service.clone()
                } else {
                    member.key.verifying_key().to_bytes().to_vec()
                },
            })
        },
        |_| Ok(segment),
    )?)
}

async fn audit(database: &str, event: &Event, accepted: bool) -> Result<()> {
    let database = database.to_owned();
    let id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut pg=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=pg.query_one("SELECT (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND e.state='committed'),(SELECT count(*) FROM capture_blob_commits WHERE charged_bytes=size_bytes AND size_bytes>0),(SELECT count(*) FROM capture_blob_attempts WHERE reserved_bytes<>0)",&[&id])?;
        ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(i64::from(accepted),1,0),"unexpected Ready count or quota");
        Ok(())
    }).await?
}

async fn station_lease(
    inbox: &std::path::Path,
    start: &CommittedEventFullView,
    source: &arkret_wire::DidCoreId,
) -> Result<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let job = json!({"start":start.event.event_id,"cut":start.commit.commit_id,"service":source,
        "focus":"recording-focus","port":listener.local_addr()?.port(),"challenge":challenge});
    let file = inbox.join("lease.tmp");
    std::fs::write(&file, serde_json::to_vec(&job)?)?;
    std::fs::rename(file, inbox.join("lease.json"))?;
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        let (mut stream, _) = listener.accept().await?;
        stream.write_all(challenge.as_bytes()).await?;
        let mut response = zeroize::Zeroizing::new(Vec::new());
        stream.take(8192).read_to_end(&mut response).await?;
        Ok(serde_json::from_slice(&response)?)
    })
    .await
    .context("recording issuer timed out")?
}
