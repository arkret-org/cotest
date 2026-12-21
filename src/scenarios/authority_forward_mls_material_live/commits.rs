//! Real Member transitions and approved replacement External Commits.
use arkret_models_crypto::MlsCommitPayload;
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, MlsGroupStateMaterial, PeerAuthorityForwardMlsRequestBody,
};
use arkret_models_kernel::content_history::PeerMlsCommitSubmission;
use arkret_wire::{ErrorCode, UuidV7};

use super::*;

#[path = "material_faults.rs"]
mod material_faults;
#[path = "recovery.rs"]
mod recovery;

pub(super) async fn execute() -> Result<CaseExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    let case = &fixture["cases"][6];
    let name = case["case_id"].as_str().context("Commit material case")?;
    ensure!(name == "every_commit_publishes_exact_post_state");
    let variants = case["variants"]
        .as_array()
        .context("Commit material variants")?;
    ensure!(variants.len() == 10);
    let scene = crate::harness::heap_future(Scene::establish).await?;
    for variant in variants {
        let label = variant["name"]
            .as_str()
            .context("Commit material variant")?;
        if label == "member_exact_post_state" {
            crate::harness::heap_future(
                crate::conformance::recovery_transaction_faults::forwarded_member_post_state,
            )
            .await?;
        } else if label == "new_member_commit_exact_post_state" {
            crate::harness::heap_future(
                crate::conformance::recovery_transaction_faults::forwarded_recovery_post_state,
            )
            .await?;
            println!(
                "[native-mls-recovery] {label} accepted_inventory=1 native_origin_source=1 independent_issuers=1"
            );
        } else if label == "new_member_commit_none" {
            crate::harness::heap_future(|| recovery::execute(label)).await?;
        } else {
            crate::harness::heap_future(|| member_variant(&scene, label)).await?;
        }
        println!("[native-mls-variant] {name}/{label}");
    }
    Ok(CaseExecutionResult {
        case_id: name.into(),
        assertions: variants.len(),
    })
}

async fn member_variant(scene: &Scene, name: &str) -> Result<()> {
    let mut base = crate::harness::heap_future(|| scene.publication()).await?;

    scene.submit(&base).await?;
    let grant = grant_realm_actions(
        &scene.governor.controller,
        &scene.governor.station,
        base.realm.as_str(),
        &scene.publisher.account,
        &[arkret_wire::CapabilityActionId::MLS_COMMIT],
    )
    .await?;
    wait_for_committed(&scene.publisher.client, &grant.event_ref).await?;
    let binding = MlsGovernanceBindingPayload::new(
        base.event.scope_ref.clone(),
        Some(base.event.event_id.clone()),
        0,
        1,
        0,
    )?;
    let state = base.group.export_state_record()?;
    let handshake = base
        .group
        .self_update_commit_with_governance_binding(&binding)?;
    let (exact_info, exact_tree) = base
        .group
        .pending_public_group_state_bytes(&handshake, &binding)?;
    let (mut info, mut tree) = (exact_info.clone(), exact_tree.clone());
    match name {
        "member_none" | "different_content_address" => {}
        "base_epoch" => {
            info = base.info.clone();
            tree = base.tree.clone();
        }
        "wrong_post_transcript" | "no_external_pub" => {
            info = material_faults::mutate(&info, name, &scene.publisher.key)?;
            if name == "wrong_post_transcript" {
                arkret::MlsPublicGroupTracker::from_external(
                    &info,
                    &tree,
                    base.event.scope_ref.canonical_mls_group_id()?.as_str(),
                    1,
                )?;
            }
        }
        "bad_group_info_signature" => *info.last_mut().context("GroupInfo signature")? ^= 1,
        "wrong_post_tree" => {
            let mut other = ArkretMlsGroup::restore_from_state_record(&state)?;
            let alternate = other.self_update_commit_with_governance_binding(&binding)?;
            tree = other
                .pending_public_group_state_bytes(&alternate, &binding)?
                .1;
            ensure!(tree != exact_tree);
        }
        _ => anyhow::bail!("unreviewed Member material variant {name}"),
    }
    let payload = MlsCommitPayload::new(
        base.event.event_id.clone(),
        0,
        &handshake,
        binding,
        BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(&info)
        ))?,
        BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(&tree)
        ))?,
    )?;
    let event = scene
        .publisher
        .client
        .author_event(
            base.realm.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let candidate = Publication {
        realm: base.realm,
        group: base.group,
        info,
        tree,
        event,
    };

    let request = PeerAuthorityForwardMlsRequestBody {
        session_anchor_at: None,
        endpoint_auth_bundles: vec![],
        service_resolutions: vec![],
        branch: AuthorityForwardBranch::AuthorityForward,
        mls_submission: PeerMlsCommitSubmission {
            mls_group_state_material: None,
            commit_event: candidate.event.clone(),
            welcomes: vec![],
            idempotency_key: UuidV7::new(uuid::Uuid::now_v7())?,
            approval_signatures: None,
            recovery_source: None,
        },
        mls_group_state_material: MlsGroupStateMaterial::from_bytes(
            &candidate.info,
            &candidate.tree,
        ),
        mls_add_claim_sources: None,
        content_backup_sources: None,
        producer_device_evidence: None,
        producer_agent_evidence: None,
    };
    let key = request.mls_submission.idempotency_key;
    let mut body = serde_json::to_value(request.http_body())?;
    if name == "member_none" {
        body.as_object_mut()
            .unwrap()
            .remove("mls_group_state_material");
    }
    if name == "different_content_address" {
        let mut changed = candidate.info.clone();
        *changed.last_mut().context("GroupInfo bytes")? ^= 1;
        body["mls_group_state_material"] =
            serde_json::to_value(MlsGroupStateMaterial::from_bytes(&changed, &candidate.tree))?;
    }
    let body = scene.sign_body(&candidate.event, body).await?;
    let expected = match name {
        "different_content_address" => ErrorCode::DigestMismatch,
        _ => ErrorCode::SchemaViolation,
    };
    scene
        .peer_outcome_with_key(&candidate, &body, Some(expected), Some(key))
        .await?;
    Ok(())
}
