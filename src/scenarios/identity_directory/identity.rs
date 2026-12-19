use anyhow::Result;
use reqwest::StatusCode;

use crate::harness::{ArkretServer, expect_api_error, expect_json};
use crate::scenarios::identity_test_support::prepare_actor_inception_for_service_did;

pub async fn identity_surface_and_receipts_work() -> Result<()> {
    let server = ArkretServer::spawn("identity-surface").await?;

    let describe = expect_json(
        server
            .http()
            .get(server.url("/_arkret/root/identity/describe")),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(describe["protocol_version"], "1.0");

    // A did:web the Station cannot fetch is never answered from a guess: the
    // resolve fails closed instead of inventing a document.
    expect_api_error(
        server
            .http()
            .post(server.url("/_arkret/root/identity/resolve"))
            .json(
                &arkret_models_identity::identity::IdentityResolveRequestBody {
                    did: arkret_wire::Did::new("did:web:alice.example")?,
                    requested_evidence_kinds: Default::default(),
                },
            ),
        StatusCode::SERVICE_UNAVAILABLE,
        "current_did_authority_unavailable",
    )
    .await?;

    let prepared = prepare_actor_inception_for_service_did(server.service_did(), "identity-alice")?;
    let actor_id = prepared.did.clone();
    let submitted = expect_json(
        server
            .http()
            .post(server.url("/_arkret/root/identity/did-operations"))
            .json(&prepared.submit_body),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(submitted["status"], "accepted");
    assert_eq!(submitted["did"], actor_id);
    assert_eq!(submitted["sequence"], 1);

    let resolved_after_submit = expect_json(
        server
            .http()
            .post(server.url("/_arkret/root/identity/resolve"))
            .json(
                &arkret_models_identity::identity::IdentityResolveRequestBody {
                    did: arkret_wire::Did::new(actor_id.clone())?,
                    requested_evidence_kinds: Default::default(),
                },
            ),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        resolved_after_submit["key_log_head"],
        arkret_canonical::canonical_sha256(&prepared.log_entry)?
    );
    assert_eq!(resolved_after_submit["sequence"], 1);
    assert_eq!(resolved_after_submit["did_document"]["id"], actor_id);

    let log_after_submit = expect_json(
        server
            .http()
            .get(server.url("/_arkret/root/identity/logs"))
            .query(&[("did", actor_id.as_str())]),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(log_after_submit["did"], actor_id);
    assert_eq!(log_after_submit["method"], "did:webvh");
    assert_eq!(log_after_submit["native_history_supported"], true);
    assert_eq!(log_after_submit["entries"].as_array().unwrap().len(), 1);
    assert_eq!(log_after_submit["entries"][0], prepared.log_entry);

    assert_eq!(
        submitted["operation_ref"],
        format!(
            "{}?versionId={}",
            actor_id,
            prepared.log_entry["versionId"].as_str().unwrap()
        )
    );
    let submitted_head = arkret_canonical::canonical_sha256(&prepared.log_entry)?;
    let receipts = expect_json(
        server
            .http()
            .get(server.url("/_arkret/root/identity/receipts"))
            .query(&[
                ("did", actor_id.as_str()),
                ("head", submitted_head.as_str()),
            ]),
        StatusCode::OK,
    )
    .await?;
    assert!(
        receipts.get("threshold_met").is_none(),
        "registry that cannot evaluate witness policy must omit threshold_met: {receipts}"
    );
    assert!(
        receipts["receipts"].as_array().is_some_and(Vec::is_empty),
        "registry without a witness must return an empty receipt set: {receipts}"
    );

    Ok(())
}
