//! Production Station and issuer processes. The independent producer has no
//! access to their configuration, databases, assertion keys or login sessions.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use arkret_models_collaboration::events_payloads::realm::RealmPolicyBundlePayload;
use arkret_models_collaboration::governance::plaintext_visibility::{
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

pub async fn run() -> Result<()> {
    crate::harness::heap_future(run_owned).await
}

async fn run_owned() -> Result<()> {
    let binary = std::env::var_os("CADRA_TEST_BINARY").context("Cadra test executable required")?;
    let deployment = actual_agent_deployment_configured(
        "cadra-upload",
        false,
        None,
        &[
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
    let mut port = crate::harness::reserve_port()?;
    let address = format!("127.0.0.1:{}", port.port());
    let did = arkret_wire::Did::new(format!("did:web:127.0.0.1%3A{}", port.port()))?;
    let source = arkret_wire::project_did_to_core_id(&did)?;
    ensure!(&source != station.service_id());
    port.release();
    let acceptor = TcpListener::new(address)
        .rustls(RustlsConfig::new(
            Keycert::new()
                .cert_from_path(cert)?
                .key_from_path(tls_key)?,
        ))
        .try_bind()
        .await?;
    let mut child = Command::new(binary)
        .env_clear()
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_default(),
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
            "delivery::tests::independent_coland_peer",
            "--nocapture",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = BufReader::new(child.stdout.take().context("Cadra stdout")?);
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
    writeln!(child.stdin.take().context("Cadra stdin")?, "go")?;
    let status = tokio::task::spawn_blocking(move || -> Result<_> {
        for line in output.lines() {
            eprintln!("{}", line?);
        }
        Ok(child.wait()?)
    })
    .await??;
    ensure!(status.success(), "Cadra transport peer failed");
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
        ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(2,0,0),"unexpected nonce or upload state");
        Ok(())
    }).await??;
    eprintln!(
        "Independent Cadra signed twice, exact transport replay refused, no unauthorized storage"
    );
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
    let visible = PlaintextVisibleServicesPayload::new(vec![PlaintextVisibleService::new(
        source,
        "media",
        vec![arkret_wire::PlaintextDataClassKind::MediaPlaintext],
        vec!["recording".into()],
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
    let grant = grant_start(&member, &realm)
        .await
        .context("publish recording capability")?;
    ensure!(grant.event.kind == EventKind::CapabilityGrant);
    eprintln!(
        "Realm policy, exact service visibility and recording grant committed. No media capture claimed."
    );
    origin.abort();
    Ok(())
}
