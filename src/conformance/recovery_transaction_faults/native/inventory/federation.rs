//! Reconcile a real remote Add that reaches the home after its recovery fence.
pub(in crate::conformance::recovery_transaction_faults::native) mod availability;
pub use succession_rekey::{forwarded_member_post_state, forwarded_recovery_post_state};
mod rekey;
mod replacement;
mod root_confirmation;
mod roster;
mod succession_rekey;
mod successor;

use std::time::Duration;

use arkret_models_collaboration::device_messages::DeviceMessagesAcknowledgementRequestBody;
use arkret_wire::{CommittedEventFullView, RealmId};

use super::*;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::ActualAgentDeployment;
use crate::scenarios::agent_runtime_live::{cross_station_agent_join, ensure_controller_sidecar};
use crate::scenarios::{
    cross_station_mls_welcome as welcome, human_device_producer_live as human,
    mls_lifecycle_live as mls,
};

async fn preparation(
    client: &TestActorClient,
    cut: &arkret_wire::CommittedEventRef,
) -> Result<ContentRecoveryPreparation> {
    let response = expect_json(
        client.get(&format!(
            "/_arkret/self/mls/content-recoveries/{}",
            cut.event_id
        )),
        reqwest::StatusCode::OK,
    )
    .await?;
    let value: ContentRecoveryPreparation = serde_json::from_value(response)?;
    value.validate_for_authorization(&cut.event_id)?;
    ensure!(value.pcr_cut == *cut);
    Ok(value)
}

async fn pending(
    client: &TestActorClient,
    cut: &arkret_wire::CommittedEventRef,
    database: &str,
) -> Result<()> {
    for _ in 0..2 {
        let read = preparation(client, cut).await?;
        ensure!(
            read.state == ContentRecoveryPreparationState::Pending
                && read.inventory_blob_ref.is_none(),
            "inventory preparation lacks its retained predecessor"
        );
        tokio::time::sleep(Duration::from_secs(6)).await;
    }
    let auth = cut.event_id.to_string();
    let count: i64 = query(database, move |db| {
        Ok(db.query_one(
            "SELECT count(*) FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1",
            &[&auth],
        )?.get(0))
    }).await?;
    ensure!(
        count == 0,
        "a pending episode published a partial inventory"
    );
    Ok(())
}

struct ClaimObservation {
    preparation: ContentRecoveryPreparation,
    document: Option<Vec<u8>>,
}

// A signed claim is itself an obligation. Its destination need not be
// reachable when the home already has the group's unique Genesis.
async fn observe_claim(
    client: &TestActorClient,
    cut: &arkret_wire::CommittedEventRef,
    database: &str,
    originals: [&CommittedEventFullView; 3],
) -> Result<ClaimObservation> {
    let remote = originals[2];
    let scope = json!(remote.event.scope_ref);
    let genesis = json!(remote.event.event_id);
    let mut first = None;
    loop {
        let scope = scope.clone();
        let authorization = cut.event_id.to_string();
        let observation = preparation(client, cut).await?;
        let (coordinates, published): (Vec<Value>, i64) = query(database, move |db| {
            let rows = db.query(
                "SELECT e.envelope->'event_id' FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                 WHERE e.kind='ak.mls.genesis' AND e.scope_ref=$1 AND c.stream_ref=$1 AND e.state='committed'
                 UNION SELECT value->'genesis_event_ref' FROM mls_group_current_states WHERE value->'effective_scope'=$1
                 UNION SELECT value->'genesis_event_ref' FROM replica_authorization_rows
                   WHERE selector->>'kind'='mls_group' AND selector->'scope_ref'=$1",
                &[&scope],
            )?;
            let published = db.query_one(
                "SELECT count(*) FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1",
                &[&authorization],
            )?.get(0);
            Ok((rows.into_iter().map(|r|r.get(0)).collect(),published))
        }).await?;
        if !coordinates.is_empty() {
            ensure!(
                coordinates.as_slice() == std::slice::from_ref(&genesis),
                "home coordinates differ from the governor's original MLS Genesis"
            );
            wait_prepared(client, cut).await?;
            let (ready, bytes) = read_document(client, cut).await?;
            let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
            ensure!(
                inventory.pcr_cut == *cut
                    && inventory.actor_id == ready.replacement.actor_id
                    && inventory.replacement == ready.replacement
                    && inventory.entries.len() == originals.len()
                    && originals.iter().all(|original| inventory
                        .entries
                        .iter()
                        .any(|entry| entry.effective_scope == original.event.scope_ref
                            && entry.genesis_event_ref == original.event.event_id))
            );
            return Ok(ClaimObservation {
                preparation: ready,
                document: Some(bytes),
            });
        }
        ensure!(
            observation.state == ContentRecoveryPreparationState::Pending
                && observation.inventory_blob_ref.is_none()
                && published == 0,
            "home published a partial inventory without remote Genesis"
        );
        if let Some(before) = first {
            ensure!(observation == before, "claim changed its fixed cut");
            return Ok(ClaimObservation {
                preparation: observation,
                document: None,
            });
        }
        first = Some(observation);
        tokio::time::sleep(Duration::from_secs(6)).await;
    }
}

async fn wait_for_replica(database: &str, event: &arkret_wire::EventId) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let event = event.to_string();
            let present: bool = query(database, move |db| {
                Ok(db.query_one("SELECT EXISTS (SELECT 1 FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed')",&[&event])?.get(0))
            }).await?;
            if present {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }).await.context("home did not replicate the winning MLS Commit")?
}

async fn read_document(
    client: &TestActorClient,
    cut: &arkret_wire::CommittedEventRef,
) -> Result<(ContentRecoveryPreparation, Vec<u8>)> {
    let ready = preparation(client, cut).await?;
    ensure!(ready.state == ContentRecoveryPreparationState::Prepared);
    let reference = ready
        .inventory_blob_ref
        .as_ref()
        .context("missing inventory ref")?;
    let bytes = client
        .get("/_arkret/self/blob/get")
        .query(&[("blob_ref", reference.as_str())])
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?
        .to_vec();
    ensure!(
        reference.as_str() == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&bytes))
    );
    Ok((ready, bytes))
}

async fn wait_prepared(
    client: &TestActorClient,
    cut: &arkret_wire::CommittedEventRef,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(110), async {
        loop {
            if preparation(client, cut).await?.state == ContentRecoveryPreparationState::Prepared {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .context("H did not reconcile the frozen inventory")??;
    Ok(())
}

async fn old_sidecar(
    home: &crate::scenarios::agent_runtime_live::coauth_session_evidence::ActualAgentDeployment,
    member: &Member,
    project: &RealmId,
    strand: &arkret_wire::StrandId,
) -> Result<CommittedEventFullView> {
    let (_, accepted) =
        ensure_controller_sidecar(&member.client, &member.account, project, strand).await?;
    let view = member.client.sdk().sidecar_get(&accepted).await?;
    ensure!(
        view.sidecar.source_realm_id == *project
            && view.sidecar.controller_account_id == member.account
    );
    let realm = view.sidecar.source_realm_id;
    let scope = ScopeRef::Realm {
        realm_id: accepted.clone(),
    };
    let binding = arkret::MlsGovernanceBindingPayload::sidecar(
        accepted,
        None,
        0,
        0,
        0,
        view.participant_authority.digest()?,
    )?;
    let mut group = member
        .mls_identity()?
        .create_group_with_governance_binding(&scope, &binding)?;
    let creator = welcome::genesis_creator_leaf_authority(&mut group, member)?;
    let (info, tree) = group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let payload = json!({"cipher_suite":ACTIVE_SUITE,"group_info_ref":arkret_wire::BlobRef::from_bytes(&info).to_string(),
       "ratchet_tree_ref":arkret_wire::BlobRef::from_bytes(&tree).to_string(),"creator_leaf_authority":creator,"governance_binding":binding,
       "created_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now())});
    let mut event = member
        .client
        .author_event(realm.as_str(), EventKind::MlsGenesis.as_str(), payload)
        .await?;
    event.scope_ref = scope;
    crate::harness::refresh_typed_event_proof_with_signing_seed(&mut event, member.key.to_bytes())?;
    let receipt = human::submit_genesis_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &event,
        &genesis_public,
    )
    .await?;
    human::ensure_commit_signed_by(&receipt, &home.station)?;
    let original = accepted_full_view(&member.client, &event.event_id).await?;
    verify_original(&original, member)?;
    ensure!(original.commit == receipt);
    Ok(original)
}

pub(in crate::conformance::recovery_transaction_faults::native) async fn run(
    case: &str,
) -> Result<()> {
    let size_limited = case == "federated_roster_byte_limit";
    let (home, governor, page_members) =
        crate::harness::heap_future(|| deployments(case, size_limited)).await?;
    crate::harness::heap_future(|| {
        run_at_stations(case, size_limited, home, governor, page_members)
    })
    .await
}

async fn deployments(
    case: &str,
    size_limited: bool,
) -> Result<(
    ActualAgentDeployment,
    ActualAgentDeployment,
    Option<Vec<Member>>,
)> {
    if size_limited || case == "federated_mixed_roster_pages" {
        let home = crate::harness::heap_future(|| crate::scenarios::agent_runtime_live::coauth_session_evidence::actual_agent_deployment_configured(
            "sidecar-owning-h", false, Some(7), &[],
        )).await?;
        let members = crate::harness::heap_future(|| roster::pages::members(&home)).await?;
        let (home, governor) = crate::harness::heap_future(|| {
            cross_station_agent_join::independent_stations_with_home(home, None)
        })
        .await
        .context("start H and G with independent issuers")?;
        return Ok((home, governor, Some(members)));
    }
    let (home, governor) =
        crate::harness::heap_future(|| cross_station_agent_join::independent_stations(None))
            .await
            .context("start H and G with independent issuers")?;
    Ok((home, governor, None))
}

async fn run_at_stations(
    case: &str,
    size_limited: bool,
    home: ActualAgentDeployment,
    mut governor: ActualAgentDeployment,
    page_members: Option<Vec<Member>>,
) -> Result<()> {
    let roster_check = match case {
        "federated_recovery_roster" => Some(roster::Check::Originals),
        "federated_mixed_roster_pages" | "federated_roster_byte_limit" => {
            Some(roster::Check::Pages {
                members: page_members.context("missing registered roster members")?,
                size_limited,
            })
        }
        _ => None,
    };
    if case == "federated_successor_rekey" {
        return crate::harness::heap_future(|| succession_rekey::run(home, governor)).await;
    }
    let h = Member::from_client(home.controller.clone(), home.account.clone())?;
    let g = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let project=governor.controller.create_realm_with(json!({"title":"Remote recovery project","public":false,"join_rule":"public","plaintext_visible_services":[home.station.service_id(),governor.station.service_id()]})).await?;
    let realm: RealmId = serde_json::from_value(project["realm_id"].clone())?;
    let strand = serde_json::from_value(project["default_strand_id"].clone())?;
    let home_join = cross_station_agent_join::controller_join(&home, &governor, &realm)
        .await
        .context("real H member joins G")?;
    governor
        .controller
        .grant_realm_actions_to_client(
            realm.as_str(),
            &h.client,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    let side = old_sidecar(&home, &h, &realm, &strand)
        .await
        .context("H Sidecar attached to G project")?;
    let direct = crate::scenarios::direct_conversation_founding_live::found_recovery_direct(
        &h,
        &home.station,
        &g,
    )
    .await
    .context("two-site Direct founding")?;
    let (mut direct_group, _, _, dm) = activate(&h, &direct.realm_id)
        .await
        .context("Direct MLS genesis")?;
    verify_original(&dm, &h)?;
    human::ensure_commit_signed_by(&dm.commit, &home.station)?;
    let dm_pair = crate::scenarios::direct_conversation_founding_live::bind_recovery_direct(
        &h,
        &g,
        &home.station,
        &governor.station,
        &direct,
        &mut direct_group,
        &dm.event.event_id,
    )
    .await
    .context("Direct pair and binding")?;
    verify_original(&dm_pair, &h)?;
    human::ensure_commit_signed_by(&dm_pair.commit, &home.station)?;
    let (mut group, genesis, _, project_original) =
        activate(&g, &realm).await.context("G Realm MLS genesis")?;
    human::ensure_commit_signed_by(&project_original.commit, &governor.station)?;
    verify_original(&project_original, &g)?;
    let h_db = home
        .station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    let g_db = governor
        .station
        .owned_database_url()
        .context("G database")?
        .to_owned();
    let http = home.http.clone();
    let origin = home.coauth.base_url().to_owned();
    let mut fixture = CanonicalApiFixture::from_owned(
        home.station,
        home.controller,
        home.http,
        home.endpoints,
        home.oidc_client_id,
    );
    observe_transitions(&h_db).await?;
    let keys = recovery::prepare_recovery_authority(&fixture.client).await?;
    let candidate = recovery::prepare_native(&fixture, &keys.method, keys.seed).await?;
    let scope = ScopeRef::realm(realm.clone());
    let old_identity = welcome::publish_one(&h)
        .await
        .context("old endpoint publishes actual key package")?;
    let (claim, _, intent) = welcome::claim_first_leaf(
        &g,
        &governor.station,
        &fixture.server,
        &h,
        &availability::current(&g, &realm).await?,
        &home_join,
    )
    .await
    .context("G claims H's actual pre-fence package")?;
    ensure!(claim.claims.len() == 1);
    let binding = arkret::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(genesis.event_id.clone()),
        0,
        1,
        0,
    )?;
    let add = group.add_member_with_governance_binding(
        &mls::claimed_keypackage_record(&claim.claims[0], &h)?,
        &binding,
    )?;
    let material = group.pending_public_group_state_bytes(&add.commit, &binding)?;
    let tracker = arkret::MlsPublicGroupTracker::from_external(
        &material.0,
        &material.1,
        scope.canonical_mls_group_id()?.as_str(),
        1,
    )?;
    let leaves = tracker.leaves()?;
    let old = leaves
        .iter()
        .find(|leaf| leaf.actor_id == h.actor)
        .context("missing actual added leaf")?;
    ensure!(
        leaves.len() == 2
            && old.signature_key.as_str()
                == arkret_canonical::base64url_encode(h.key.verifying_key().as_bytes())
    );
    let (payload, material) = mls::commit_payload_with_public_material(
        &group,
        genesis.event_id.clone(),
        0,
        &add.commit,
        binding,
    )?;
    let info = payload.group_info_ref().to_string();
    let tree = payload.ratchet_tree_ref().to_string();
    let locally_available: i64 = query(&h_db, move |db| {
        Ok(db
            .query_one(
                "SELECT count(*) FROM blobs WHERE id IN ($1,$2)",
                &[&info, &tree],
            )?
            .get(0))
    })
    .await?;
    ensure!(
        locally_available == 0,
        "the remote Add's publications already exist on H"
    );
    let event = g
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let delivery = mls::signed_welcome(&g, &event, &h, &add.welcome)?;
    if matches!(
        case,
        "federated_rekey"
            | "federated_root_confirmation"
            | "federated_recovery_roster"
            | "federated_mixed_roster_pages"
            | "federated_roster_byte_limit"
    ) {
        let winner =
            welcome::submit_mls_commit(&material, &g, &event, std::slice::from_ref(&delivery))
                .await?;
        human::ensure_commit_signed_by(&winner, &governor.station)?;
        let (_, acknowledgement_token) = welcome::wait_for_welcome(&h, &delivery).await?;
        let accepted = accepted_full_view(&h.client, &event.event_id).await?;
        ensure!(accepted.commit == winner);
        verify_original(&accepted, &g)?;
        let mut old_group = arkret::ArkretMlsGroup::join_from_verified_welcome_delivery(
            old_identity,
            &delivery,
            &accepted,
        )?;
        crate::scenarios::message_mls_cross_station_live::install_bindings(
            &mut old_group,
            &[&g, &h],
        )
        .await?;
        let journal = tempfile::tempdir()?;
        crate::scenarios::agent_runtime_live::durable_group(
            &mut old_group,
            &journal.path().join("old-device.json"),
        )?;
        ensure!(old_group.epoch() == 1);
        use crate::harness::CanonicalJsonBody as _;
        h.client
            .post("/_arkret/self/device-messages/ack")
            .canonical_json(&DeviceMessagesAcknowledgementRequestBody {
                acknowledgement_token,
            })?
            .send()
            .await?
            .error_for_status()?;
        crate::scenarios::direct_conversation_founding_live::consume_member_welcome(
            &h,
            &intent.claim_request_id,
            &claim.claims[0],
            &delivery,
            &scope,
            old_group.epoch(),
        )
        .await?;
        let message_content = arkret::ContentBlock::text("queued on the old member device");
        let original = h.client.author_event(
            realm.as_str(),
            EventKind::MessageCreate.as_str(),
            json!({"strand_id": strand, "track_name": "discussion", "content": message_content}),
        ).await?;
        let (message, _) = crate::harness::content::seal_device_message(
            &h.client,
            &mut old_group,
            &event.event_id,
            original,
        )
        .await
        .context("old member sealing a real epoch-1 message")?;
        let completed = candidate.submit_native().await?;
        let grant = issue(&http, &origin, &completed).await?;
        let client = accepted_client(&fixture, &completed, &grant)?;
        let cut = &completed
            .completion
            .completion_attestation
            .device_authorization_event_ref;
        wait_prepared(&client, cut).await?;
        let document = read_document(&client, cut).await?;
        let inv: ContentRecoveryInventory = serde_json::from_slice(&document.1)?;
        ensure!(
            inv.pcr_cut == *cut
                && inv.entries.len() == 3
                && inv.replacement == document.0.replacement
        );
        let replacement = Member::from_client(client, h.account.clone())?;
        return crate::harness::heap_future(|| {
            rekey::run(
                &replacement,
                &h,
                &g,
                &mut fixture.server,
                &governor.station,
                &mut group,
                &project_original,
                &accepted,
                &inv,
                &message,
                &h_db,
                &g_db,
                roster_check,
                (case == "federated_root_confirmation").then_some((
                    &keys,
                    completed
                        .completion
                        .recovery_receipt
                        .new_model_generation_ref,
                )),
            )
        })
        .await;
    }
    let originals = [&side, &dm, &project_original];
    let (ancestor, candidate) = if case == "federated_successor_inventory" {
        // Supersede one episode while the original Add is still unresolved.
        let early = candidate.submit_native().await?;
        let grant = issue(&http, &origin, &early).await?;
        fixture.client = accepted_client(&fixture, &early, &grant)?;
        let cut = &early
            .completion
            .completion_attestation
            .device_authorization_event_ref;
        let frozen = observe_claim(&fixture.client, cut, &h_db, originals).await?;
        (
            Some(frozen),
            recovery::prepare_native(&fixture, &keys.method, keys.seed).await?,
        )
    } else {
        (None, candidate)
    };
    let completed = candidate.submit_native().await?;
    let grant = issue(&http, &origin, &completed).await?;
    let client = accepted_client(&fixture, &completed, &grant)?;
    let cut = &completed
        .completion
        .completion_attestation
        .device_authorization_event_ref;
    let frozen_auth = cut.event_id.to_string();
    let frozen_scope = json!(scope);
    let intent_digest = arkret_canonical::canonical_sha256(&intent)?;
    let frozen_count: i64 = query(&h_db, move |db| {
        Ok(db
            .query_one(
                "SELECT count(*) FROM content_recovery_census_sources
             WHERE authorization_event_ref=$1 AND source_kind='incoming_claim'
               AND effective_scope=$2 AND source->>'request_digest'=$3",
                &[&frozen_auth, &frozen_scope, &intent_digest],
            )?
            .get(0))
    })
    .await?;
    ensure!(
        frozen_count == 1,
        "native episode did not freeze the exact unresolved remote claim"
    );
    let online = observe_claim(&client, cut, &h_db, originals)
        .await
        .context("unresolved claim with both Stations online")?;
    fixture.server.stop_external_process().await?;
    let winner = welcome::submit_mls_commit(&material, &g, &event, std::slice::from_ref(&delivery))
        .await
        .context("winning Add while H is unreachable")?;
    human::ensure_commit_signed_by(&winner, &governor.station)?;
    let accepted = accepted_full_view(&g.client, &event.event_id).await?;
    verify_original(&accepted, &g)?;
    ensure!(accepted.commit == winner);
    governor.station.stop_external_process().await?;
    fixture.server.start_external_process().await?;
    let offline = observe_claim(&client, cut, &h_db, originals)
        .await
        .context("remote winner still unreachable after H restart")?;
    governor.station.start_external_process().await?;
    wait_for_replica(&h_db, &event.event_id).await?;
    wait_prepared(&client, cut).await?;
    let document = read_document(&client, cut).await?;
    for observation in [&online, &offline] {
        if let Some(bytes) = &observation.document {
            ensure!(
                observation.preparation == document.0 && bytes == &document.1,
                "the winning Add changed an already prepared inventory"
            );
        }
    }
    let event_id = event.event_id.to_string();
    let (replica_event, replica_commit): (Value, Value) = query(&h_db, move |db| {
        let row = db.query_one(
            "SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c
             ON c.event_pk=e.pk WHERE e.state='committed' AND e.envelope->>'event_id'=$1",
            &[&event_id],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await?;
    ensure!(
        replica_event == json!(accepted.event) && replica_commit == json!(accepted.commit),
        "the home replica differs from the governor's signed originals"
    );
    let inv: ContentRecoveryInventory = serde_json::from_slice(&document.1)?;
    ensure!(
        inv.entries.len() == 3
            && inv.actor_id == h.actor
            && inv.pcr_cut == *cut
            && inv.replacement == document.0.replacement
    );
    ensure!(arkret_canonical::canonical_json_bytes(&inv)? == document.1);
    let mut groups = Vec::new();
    for (name, first, last) in [
        ("sidecar", &side, &side),
        ("direct", &dm, &dm_pair),
        ("remote_realm", &project_original, &accepted),
    ] {
        let entry = inv
            .entries
            .iter()
            .find(|e| e.effective_scope == first.event.scope_ref)
            .context("missing activated scope")?;
        ensure!(entry.genesis_event_ref == first.event.event_id);
        let first_source = if name == "remote_realm" {
            &accepted.commit
        } else {
            &first.commit
        };
        let scope = json!(entry.effective_scope);
        let actor = json!(h.actor);
        let admission: Value=query(&h_db,move|db| Ok(db.query_one("SELECT first_source FROM content_endpoint_admission_history WHERE effective_scope=$1 AND binding->'actor_id'=$2",&[&scope,&actor])?.get(0))).await?;
        ensure!(
            admission["commit_id"] == json!(first_source.commit_id)
                && admission["event_id"] == json!(first_source.event_ref)
                && admission["stream_position"] == json!(first_source.stream_position)
                && admission["stream_ref"] == json!(first_source.stream_ref)
        );
        groups.push(json!({"group":name,"entry":entry,"original_admission":admission,"base_commit":last.commit.commit_id}));
    }
    let event_id = event.event_id.to_string();
    let claim_id = delivery.keypackage_claim_ref.to_string();
    let signed: arkret_wire::KeyPackageClaimAttestation = query(&g_db, move |db| {
        let row = db.query_one(
            "SELECT claim_attestation,claim_issuer_resolution FROM mls_roster_add_claims
            WHERE commit_event_ref=$1 AND claim_id=$2",
            &[&event_id, &claim_id],
        )?;
        let proof: arkret_wire::KeyPackageClaimAttestation = serde_json::from_value(row.get(0))?;
        let resolution = serde_json::from_value(row.get(1))?;
        arkret::verify_keypackage_claim_attestation(&proof, &proof.issuer_station_id, &resolution)?;
        Ok(proof)
    })
    .await?;
    let welcome_id = delivery.welcome_id.to_string();
    let (queued, bound): (i64, i64) = query(&h_db, move |db| {
        let row = db.query_one(
            "SELECT (SELECT count(*) FROM mls_welcome_deliveries WHERE welcome_id=$1),
                    (SELECT count(*) FROM keypackage_claim_welcome_bindings WHERE welcome_id=$1)",
            &[&welcome_id],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await?;
    ensure!(
        queued == 0 && bound == 0,
        "late Add created a revoked-device Welcome or delivery binding"
    );
    ensure!(
        claim
            .claims
            .iter()
            .any(|entry| entry.claim_attestation == signed)
            && signed.request_digest.as_str() == arkret_canonical::canonical_sha256(&intent)?
            && signed.claim_id == delivery.keypackage_claim_ref
    );
    ensure!(read_document(&client, cut).await? == document);
    fixture.server.restart_external_process().await?;
    governor.station.restart_external_process().await?;
    ensure!(read_document(&client, cut).await? == document);
    let auth = cut.event_id.to_string();
    let (transitions,documents):(Vec<String>,i64)=query(&h_db,move |db|{
        let states=db.query("SELECT state FROM cotest_inventory_transitions WHERE authorization_ref=$1 ORDER BY seq",&[&auth])?.into_iter().map(|row|row.get(0)).collect();
        let count=db.query_one("SELECT count(*) FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1",&[&auth])?.get(0);
        Ok((states,count))
    }).await?;
    ensure!(transitions == ["pending", "prepared"] && documents == 1);
    if let Some(dir) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let evidence = json!({
            "groups": groups, "pending_online": online.document.is_none(), "pending_offline": offline.document.is_none(),
            "transitions": transitions, "documents": documents,
            "revoked_device_welcomes": queued, "revoked_device_welcome_bindings": bound,
            "preparation": document.0, "inventory_byte_length": document.1.len(),
            "inventory_sha256": arkret_canonical::sha256_hex(&document.1),
            "inventory_digest": arkret_crypto::content_history::recovery_inventory_digest(&inv)?,
            "remote_add": {"event": event.event_id, "commit": winner.commit_id, "home_blobs_before_add": locally_available,
                "welcome_id": delivery.welcome_id, "original_claim": intent.claim_request_id,
                "attestation_digest": arkret_canonical::canonical_sha256(&signed)?},
            "station_h": process_evidence(fixture.server.native_process_identity()?)?,
            "station_g": process_evidence(governor.station.native_process_identity()?)?
        });
        std::fs::write(
            std::path::PathBuf::from(dir).join("recovery-native-federated-inventory.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    }
    if let Some(ancestor) = ancestor {
        fixture.client = client;
        let next = recovery::prepare_native(&fixture, &keys.method, keys.seed).await?;
        let removed = successor::remove_old_leaf(
            &g,
            &mut fixture.server,
            &governor.station,
            &mut group,
            &project_original,
            &accepted,
            old.leaf_index,
        )
        .await?;
        governor.station.stop_external_process().await?;
        fixture.server.start_external_process().await?;
        let held = successor::withhold_predecessor(&h_db, &document.0).await?;
        let next = next.submit_native().await?;
        let grant = issue(&http, &origin, &next).await?;
        let next_client = accepted_client(&fixture, &next, &grant)?;
        successor::verify(
            &mut fixture.server,
            &mut governor.station,
            &h_db,
            &next_client,
            &next
                .completion
                .completion_attestation
                .device_authorization_event_ref,
            &document,
            held,
            &ancestor,
            &accepted,
            &removed,
        )
        .await?;
    }
    Ok(())
}
