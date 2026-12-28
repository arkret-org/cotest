//! Only the local controller's signed device claim can allocate a sibling package.
use arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody;
use arkret_models_crypto::{
    KeyPackagesClaimResponseBody, KeyPackagesUploadResponseBody, SidecarDeviceAllocation,
};
use arkret_wire::{
    EndpointId, ErrorCode, MlsFirstLeafRequestBody, MlsJoinSigner, Problem, ReasonCode,
};
use reqwest::StatusCode;
use serde_json::Value;

use super::*;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;
use crate::scenarios::mls_lifecycle_live::{
    claim_request_between_scoped, post_bytes_at, post_claim, sign_device_claim, upload_durable_cut,
};

mod add_replay;
mod pending_add;

async fn durable_state(url: &str) -> Result<Value> {
    let mut cut = upload_durable_cut(url).await?;
    cut["acceptance"] = acceptance_rows(url).await?;
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        for table in [
            "mls_first_leaf_consents",
            "sidecar_ensure_receipts",
            "keypackage_claim_sources",
            "mls_welcome_provenance",
            "mls_recipient_claim_winners",
            "mls_claim_entry_finalities",
            "mls_endpoint_current_bindings",
            "mls_roster_leaf_origins",
            "mls_roster_add_claims",
            "capability_quota_counters",
            "capability_quota_buckets",
            "capability_quota_consumptions",
            "notifications",
            "event_notification_relay",
        ] {
            let query = format!(
                "SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)), '[]'::jsonb) FROM {table} r"
            );
            cut[table] = db.query_one(&query, &[])?.get(0);
        }
        Ok(cut)
    }).await?
}

async fn refused(
    label: &str,
    (status, raw): (StatusCode, Vec<u8>),
    code: ErrorCode,
    url: &str,
    before: &Value,
) -> Result<()> {
    let problem: Problem = serde_json::from_slice(&raw)
        .with_context(|| format!("{label}: expected a Problem, got {status}"))?;
    let expected = match code {
        ErrorCode::EndpointRevokedOrFenced => 403,
        ErrorCode::FailedPrecondition => 409,
        _ => code.http_status(),
    };
    ensure!(
        status.as_u16() == expected
            && problem.status == expected
            && problem.problem_type == code.type_uri()
            && problem.title == code.title()
            && problem.validate().is_ok(),
        "{label}: unexpected refusal {status} {} ({})",
        problem.code(),
        problem.diagnostic_code()
    );
    if code == ErrorCode::InvalidRequest {
        ensure!(
            problem.extensions.len() == 1
                && problem.diagnostic_code() == ReasonCode::CLAIM_FAILED
                && problem.detail == "KeyPackage claim failed",
            "{label}: non-opaque claim refusal"
        );
    }
    if code == ErrorCode::FailedPrecondition {
        ensure!(
            problem.diagnostic_code() == "failed_precondition"
                && !problem.extensions.contains_key("reason_code"),
            "{label}: unexpected reader-cut reason {}",
            problem.diagnostic_code()
        );
    }
    if code == ErrorCode::EndpointRevokedOrFenced {
        ensure!(
            problem.diagnostic_code() == ReasonCode::DEVICE_UNAUTHORIZED,
            "{label}: unexpected old-device reason {}",
            problem.diagnostic_code()
        );
    }
    if code == ErrorCode::CapabilityDenied {
        ensure!(
            problem.diagnostic_code() == "capability_denied"
                && !problem.extensions.contains_key("reason_code"),
            "{label}: unexpected target-device reason {}",
            problem.diagnostic_code()
        );
    }
    let after = durable_state(url).await?;
    for (table, rows) in before.as_object().context("durable cut")? {
        ensure!(&after[table] == rows, "{label}: changed {table}");
    }
    Ok(())
}

pub async fn run() -> Result<()> {
    crate::harness::heap_future(|| exercise(Change::None)).await
}

pub async fn run_reader_change() -> Result<()> {
    crate::harness::heap_future(|| exercise(Change::Reader)).await
}

pub async fn run_generation_change() -> Result<()> {
    crate::harness::heap_future(|| exercise(Change::Generation)).await
}

pub async fn run_target_revocation() -> Result<()> {
    crate::harness::heap_future(|| exercise(Change::RevokeTarget)).await
}

pub async fn run_add_replay() -> Result<()> {
    crate::harness::heap_future(|| exercise(Change::LostAdd)).await
}

enum Change {
    None,
    LostAdd,
    Reader,
    Generation,
    RevokeTarget,
}

async fn revoke_target(
    coauth: &MockCoauthIntrospectionServer,
    controller: &Member,
    target: &Member,
    sidecar: &RealmId,
) -> Result<()> {
    use arkret_http_client::{Auth, Client, DpopAuth};

    use crate::harness::ClientSession;
    use crate::scenarios::device_revoke_live::{DeviceAuthor, create};

    let ClientSession::Canonical { grant, signing_key } = controller.client.session() else {
        bail!("device revocation requires the controller's bound grant");
    };
    // The Station client is pinned to a different port. DeviceAuthor checks
    // this issuer against the Station description before requesting approval.
    let origin: url::Url = coauth.origin().parse()?;
    ensure!(origin.scheme() == "http" && origin.host_str() == Some("127.0.0.1"));
    let port = origin.port().context("missing fixture authority port")?;
    let key = signing_key.clone();
    let authority = Client::builder(origin)
        .allow_insecure_localhost()
        .loopback_service_discovery("127.0.0.1", port)?
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            grant.clone(),
            move |request| {
                garth::session::dpop::build_http_dpop_proof(request, &key)
                    .map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
            },
        )))
        .build()?;
    let author = DeviceAuthor::from_client(&controller.client)?.with_approval_client(authority);
    let revoke = author.revoke(target.device.as_str()).await?;
    create(&controller.client, &revoke).await?;

    // Only the target lost authority. The original sender still has its
    // live leaf and the group has not advanced since the allocation.
    let current = controller.client.sdk().sidecar_get(sidecar).await?;
    ensure!(
        current.mls_context.current_controller_device_ready && current.mls_context.epoch == 0,
        "revoking the unjoined Device also changed the controller's Sidecar readiness"
    );
    Ok(())
}

async fn exercise(change: Change) -> Result<()> {
    let Some(home) = database(GROUP)? else {
        return Ok(());
    };
    let peer_db = database(GROUP)?.context("second Station database")?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let url = &home.connect_url;
    let Some(servers) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[
            station_env(url, &coauth),
            station_env(&peer_db.connect_url, &coauth),
        ],
    )
    .await?
    else {
        return skip_or_fail(GROUP, "two real Coland Stations required");
    };
    let station = servers.server(0);
    let peer = servers.server(1);
    let owner = "sidecar-claim-owner";
    let controller = Member::provision(
        station,
        &coauth,
        owner,
        "ak:device:01904100-0000-7000-8000-000000002875",
    )
    .await?;
    let client = &controller.client;
    let created = client
        .create_realm_with(json!({
            "title":"Private Sidecar","public":false,"join_rule":"public",
            "plaintext_visible_services":[station.service_id()]
        }))
        .await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("source Realm")?)?;
    let join = created["event_response"]["commits"]
        .as_array()
        .and_then(|v| v.last())
        .context("controller join")?;
    let (request, mut group) = client
        .sidecar_unit_with_group(&realm, "sidecar-claims-0001")
        .await?;
    let genesis = &request
        .body
        .mls_genesis_submission
        .as_ref()
        .context("private Genesis")?
        .event;
    let sidecar = request.target()?;
    let accepted = client
        .sdk()
        .sidecar_ensure(&client.verify_publication(request.clone())?)
        .await?;
    accepted.validate_for_request(&request)?;
    ensure!(matches!(
        accepted,
        SidecarEnsureResponseBody::Committed { .. }
    ));
    let agent = if matches!(change, Change::Reader) {
        Some(
            crate::harness::heap_future(|| {
                pending_add::join_reader(station, &coauth, &controller, &realm, &sidecar, join)
            })
            .await?,
        )
    } else {
        None
    };
    let target = Member::provision(
        station,
        &coauth,
        owner,
        "ak:device:01904100-0000-7000-8000-000000002876",
    )
    .await?;
    ensure!(target.account == controller.account && target.device != controller.device);
    let identity = target.mls_identity().await?;
    let record = identity.key_package_record()?;
    let upload = identity.signed_key_packages_upload_request(
        std::slice::from_ref(&record),
        target.method.as_str(),
    )?;
    let uploaded: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            target
                .client
                .post("/_arkret/self/keys/keypackages/upload")
                .canonical_json(&upload)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        uploaded.accepted_count == 1
            && uploaded.keypackage_refs == [record.keypackage_ref.to_string()]
    );
    let ordinary = claim_request_between_scoped(
        &controller,
        station,
        station,
        &target,
        &genesis.scope_ref,
        [81; 16],
        jiff::SignedDuration::from_mins(4),
    )?;
    let mut claim = claim_request_between_scoped(
        &controller,
        station,
        station,
        &target,
        &genesis.scope_ref,
        [82; 16],
        jiff::SignedDuration::from_mins(4),
    )?;
    claim.sidecar_device_allocation = Some(Box::new(SidecarDeviceAllocation {
        device_generation: 1,
        device_authorize_event_id: target.authorize_event_id.clone(),
        genesis_event_id: genesis.event_id.clone(),
        base_group_state_event_id: genesis.event_id.clone(),
        epoch: 0,
        permission_commit_id: None,
    }));
    sign_device_claim(&controller, &mut claim)?;
    claim.validate_shape().map_err(anyhow::Error::msg)?;
    let before = durable_state(url).await?;
    let key = claim.claim_request_token.as_str();
    let transport = station.signed_peer_post_request_with_idempotency_key(
        peer,
        "/_arkret/peer/keys/keypackages/claim",
        &arkret_canonical::canonical_json_bytes(&claim)?,
        station.service_id(),
        Some(key),
    )?;
    let response = station.http().execute(transport).await?;
    refused(
        "peer",
        (response.status(), response.bytes().await?.to_vec()),
        ErrorCode::InvalidRequest,
        url,
        &before,
    )
    .await?;
    let first = MlsFirstLeafRequestBody {
        realm_id: sidecar.clone(),
        target_membership_commit_id: serde_json::from_value(join["commit_id"].clone())?,
        caller: MlsJoinSigner {
            actor_id: controller.actor.clone(),
            endpoint: EndpointId::Device {
                device_id: controller.device.clone(),
            },
            authorization_event_ref: controller.authorize_event_id.clone(),
            verification_method: controller.method.clone(),
        },
        leaf_allocation: None,
    };
    first.validate()?;
    refused(
        "first-leaves",
        post_bytes_at(client, "/_arkret/self/mls/first-leaves/reconcile", &first).await?,
        ErrorCode::InvalidRequest,
        url,
        &before,
    )
    .await?;
    let approval = SidecarEnsureHttpBody {
        realm_id: Some(sidecar.clone()),
        claim_confirmed_agent_keypackages: Some(true),
        confirmed_agent_claim_requests: Some(vec![claim.clone()]),
        ..Default::default()
    };
    let response = client
        .post("/_arkret/self/sidecars/ensure")
        .header("Idempotency-Key", key)
        .canonical_json(&approval)?
        .send()
        .await?;
    refused(
        "agent approval",
        (response.status(), response.bytes().await?.to_vec()),
        ErrorCode::SchemaViolation,
        url,
        &before,
    )
    .await?;
    refused(
        "missing allocation",
        post_claim(client, &ordinary).await?,
        ErrorCode::InvalidRequest,
        url,
        &before,
    )
    .await?;
    let (status, bytes) = if matches!(change, Change::None) {
        super::lost_response::interrupt(
            client
                .post("/_arkret/self/keys/keypackages/claim")
                .header("idempotency-key", key)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(arkret_canonical::canonical_json_bytes(&claim)?),
        )
        .await
        .context("lose the owner's single-use allocation response")?
    } else {
        post_claim(client, &claim).await?
    };
    ensure!(status == StatusCode::OK, "owner claim: {status}");
    let accepted: KeyPackagesClaimResponseBody = serde_json::from_slice(&bytes)?;
    accepted
        .validate_for_request(&claim)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        accepted.claims.len() == 1
            && accepted.claims[0].keypackage_ref == record.keypackage_ref.to_string()
    );
    let spent = durable_state(url).await?;
    let replay = post_claim(client, &claim).await?;
    ensure!(
        replay == (status, bytes) && durable_state(url).await? == spent,
        "owner replay changed the receipt or durable state"
    );
    if matches!(change, Change::None) {
        return Ok(());
    }
    let submission = crate::harness::heap_future(|| {
        pending_add::signed(&controller, &target, &realm, genesis, &mut group, &accepted)
    })
    .await?;
    // Freeze the HTTP body and retry key before changing either authority.
    let body = arkret_canonical::canonical_json_bytes(&submission.http_body())?;
    let add_key = submission
        .http_idempotency_key()
        .context("missing Add retry key")?
        .as_uuid()
        .to_string();
    let send = || {
        client
            .post("/_arkret/self/events")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", add_key.as_str())
            .body(body.clone())
    };
    let (label, code) = match change {
        Change::None => unreachable!(),
        Change::LostAdd => {
            pending_add::assert_unspent(&spent, &claim, &accepted)?;
            return crate::harness::heap_future(|| {
                add_replay::verify(send, &target, identity, &realm, &accepted, &submission, url)
            })
            .await;
        }
        Change::Reader => {
            let reader = agent.as_ref().context("missing Sidecar Agent")?;
            crate::harness::heap_future(|| {
                pending_add::change_reader(&controller, reader, &sidecar, genesis)
            })
            .await?;
            ("reader change", ErrorCode::FailedPrecondition)
        }
        Change::Generation => {
            crate::harness::heap_future(|| {
                super::generation_change::advance(station, &coauth, &controller, &target, url)
            })
            .await?;
            (
                "device generation change",
                ErrorCode::EndpointRevokedOrFenced,
            )
        }
        Change::RevokeTarget => {
            crate::harness::heap_future(|| revoke_target(&coauth, &controller, &target, &sidecar))
                .await?;
            ("target revoked after claim", ErrorCode::CapabilityDenied)
        }
    };
    let before = durable_state(url).await?;
    pending_add::assert_unspent(&before, &claim, &accepted)?;
    // Create the transport proof only now, so an expired request proof cannot
    // be mistaken for a refusal of the old device or reader allocation.
    let response = send().send().await?;
    refused(
        label,
        (response.status(), response.bytes().await?.to_vec()),
        code,
        url,
        &before,
    )
    .await?;
    pending_add::assert_no_retry_record(url, add_key).await
}
