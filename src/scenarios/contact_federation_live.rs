//! A two-Station Contact request and normal response over the durable peer
//! carrier. Both directions must converge on the same accepted round.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use arkret::contact_operations::{ContactPeer, ContactState, ContactTombstoneRequestBody};
use arkret_models_collaboration::contact_operations::RequestAcceptanceReceipt;
use arkret_models_collaboration::direct_conversation::{
    DirectConversationResolveRequestBody, DirectConversationResolveResponseBody,
};
use arkret_models_collaboration::governance::peer_contact::{
    ContactIntroductionEvidence, PeerContactAddress,
};
use arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence;
use arkret_models_kernel::governance::invite_addressing::{
    InviteLocatorIssueRequestBody, InviteLocatorResolveRequestBody, PrincipalLocator,
};
use arkret_signatures::webvh::validate_webvh_history_at;
use arkret_wire::{ActorId, Did, DidUrl};
use reqwest::StatusCode;

use crate::harness::{TestActorClient, TestServerGroup, expect_json, test_service_signing_key};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{database, standard_client, station_env};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;

const GROUP: &str = "contact-federation-live";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002141";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002142";
const CAROL_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002143";

async fn service_webvh_history(
    server: &crate::harness::ArkretServer,
) -> Result<Vec<serde_json::Value>> {
    let body = server
        .http()
        .get(server.url("/webvh/service/did.jsonl"))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(anyhow::Error::from))
        .collect()
}

/// Only the digest is returned to the submitting client. The rotation
/// scenario reads the original from the originating Station's owned database.
async fn stored_receipt(
    url: &str,
    accepted: (arkret_wire::Event, arkret_wire::Hash),
) -> Result<RequestAcceptanceReceipt> {
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<RequestAcceptanceReceipt> {
        let mut client = postgres::Client::connect(&url, postgres::NoTls)?;
        for row in client.query("SELECT request_receipts::text FROM contacts", &[])? {
            let receipts: Vec<RequestAcceptanceReceipt> =
                serde_json::from_str(&row.get::<_, String>(0))?;
            for receipt in receipts {
                if receipt.core.request_event_ref == accepted.0.event_id {
                    ensure!(
                        arkret_canonical::canonical_sha256(&receipt)? == accepted.1.as_str(),
                        "stored receipt differs from the frozen request response"
                    );
                    return Ok(receipt);
                }
            }
        }
        bail!("accepted Contact receipt missing at origin")
    })
    .await?
}

fn receipt_key_at(
    did: &Did,
    history: &[serde_json::Value],
    receipt: &RequestAcceptanceReceipt,
) -> Result<ed25519_dalek::VerifyingKey> {
    let point = validate_webvh_history_at(did, history, receipt.core.accepted_at)?;
    let method_id = receipt.signature.verification_method.as_str();
    ensure!(
        point.document["assertionMethod"]
            .as_array()
            .is_some_and(|methods| methods
                .iter()
                .any(|method| method.as_str() == Some(method_id))),
        "receipt signer is absent from the historical assertionMethod"
    );
    let method = point.document["verificationMethod"]
        .as_array()
        .and_then(|methods| methods.iter().find(|method| method["id"] == method_id))
        .context("receipt signer has no historical verification method")?;
    let public = method["publicKeyMultibase"]
        .as_str()
        .context("historical receipt method has no public key")?;
    Ok(ed25519_dalek::VerifyingKey::from_bytes(
        &arkret_canonical::decode_ed25519_multibase(public)?,
    )?)
}

pub(crate) async fn issued_locator(holder: &TestActorClient) -> Result<PrincipalLocator> {
    issued_locator_with_ttl(holder, 900).await
}

async fn issued_locator_with_ttl(
    holder: &TestActorClient,
    ttl_seconds: u32,
) -> Result<PrincipalLocator> {
    let issued = expect_json(
        holder
            .post("/_arkret/self/invite-locators")
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .json(&InviteLocatorIssueRequestBody {
                replaces_locator_id: None,
                ttl_ms: Some(u64::from(ttl_seconds) * 1000),
                ..Default::default()
            }),
        StatusCode::OK,
    )
    .await?;
    let token = issued["locator_token"]
        .as_str()
        .context("locator issue omitted locator_token")?;
    // Only issue uses the holder session. Resolution authenticates the body token.
    holder
        .sdk()
        .resolve_invite_locator(&InviteLocatorResolveRequestBody::new(token))
        .await
        .context("resolve the issued Contact locator")
}

pub(crate) async fn wait_contact(
    holder: &TestActorClient,
    peer: &ActorId,
    state: ContactState,
) -> Result<arkret::contact_operations::ContactView> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_row = None;
    loop {
        if let Some(row) = holder
            .sdk()
            .contacts_list()
            .await?
            .contacts
            .into_iter()
            .find(|row| row.peer.contact_actor_id() == *peer)
        {
            if row.state == state {
                return Ok(row);
            }
            last_row = Some(row);
        }
        if Instant::now() >= deadline {
            bail!(
                "Contact at {} did not reach {state:?} for {peer}; last row: {last_row:?}",
                holder.service_id(),
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn tombstone_contact(
    holder: &TestActorClient,
    row: &arkret::contact_operations::ContactView,
) -> Result<()> {
    use arkret::contact_operations::ContactTombstoneResponseBody;
    let next = row
        .next_prepare_input
        .as_ref()
        .context("accepted Contact has no direction cursor")?;
    let path = "/_arkret/self/contacts/tombstone";
    let signed_event=holder.contact_mutation(serde_json::json!({
        "peer":row.peer,"contact_round_digest":next.contact_round_digest,"revision":next.revision,"predecessor_event_id":next.predecessor_event_ref,
    }),arkret_wire::event_kind_str::CONTACT_TOMBSTONE).await?;
    let commit = holder.verify_publication(ContactTombstoneRequestBody { signed_event })?;
    let frozen = arkret_canonical::canonical_json_bytes(&commit)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let committed: ContactTombstoneResponseBody = loop {
        let response = crate::harness::send_recorded(
            holder
                .post(path)
                .header("content-type", "application/json")
                .header("Idempotency-Key", commit.signed_event.event_id.as_str())
                .body(frozen.clone()),
        )
        .await?;
        if response.status == StatusCode::OK {
            break serde_json::from_value(response.json()?)?;
        }
        let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
        ensure!(
            response.status == StatusCode::SERVICE_UNAVAILABLE
                && problem.error_code() == Some(arkret_wire::ErrorCode::TemporarilyUnavailable)
                && Instant::now() < deadline,
            "frozen Contact tombstone commit did not recover: {}",
            response.context()
        );
        // Retry only the original canonical commit body, including the signed
        // Event and its idempotency key. A lineage conflict is never retried.
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let ContactTombstoneResponseBody::Accepted {
        head_event_id,
        revision,
    } = &committed
    else {
        bail!("cross-Station tombstone was not accepted: {committed:?}")
    };
    ensure!(
        head_event_id == &commit.signed_event.event_id && revision == &next.revision,
        "tombstone result changed its signed head"
    );
    let state = holder.contact_prestate(row.peer.clone()).await?;
    crate::scenarios::native_operation_contracts::validate_operation_response(
        arkret_wire::ServiceOperationId::SelfContactPrestateReadResolveV1,
        &state,
    )?;
    ensure!(
        state.closed_fact.is_some()
            && state
                .own_direction_head
                .is_some_and(|h| h.head_event_id == *head_event_id && h.revision == *revision),
        "tombstone not reflected in authenticated prestate"
    );
    Ok(())
}

async fn scope_update_contact(
    holder: &TestActorClient,
    row: &arkret::contact_operations::ContactView,
    scopes: Vec<arkret::contact_operations::ContactScope>,
) -> Result<arkret::contact_operations::ContactScopeUpdateResponseBody> {
    use arkret::contact_operations::*;
    let next = row
        .next_prepare_input
        .as_ref()
        .context("accepted Contact cursor missing")?;
    let signed_event=holder.contact_mutation(serde_json::json!({
        "peer":row.peer,"contact_round_digest":next.contact_round_digest,"revision":next.revision,"predecessor_event_id":next.predecessor_event_ref,"granted_to_peer_scopes":scopes,
    }),arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE).await?;
    let event_id = signed_event.event_id.clone();
    let frozen = holder.verify_publication(ContactScopeUpdateRequestBody { signed_event })?;
    let outcome = holder.sdk().contacts_scope_update(&frozen).await?;
    let replay = holder.sdk().contacts_scope_update(&frozen).await?;
    ensure!(
        matches!(&outcome,ContactScopeUpdateResponseBody::Accepted {head_event_id,revision} if head_event_id==&event_id && *revision==next.revision),
        "scope update changed the signed direction head"
    );
    ensure!(
        serde_json::to_value(&outcome)? == serde_json::to_value(&replay)?,
        "scope commit retry changed its frozen source result"
    );
    let ContactScopeUpdateResponseBody::Accepted { .. } = outcome else {
        bail!("scope update did not commit: {outcome:?}");
    };
    Ok(outcome)
}

struct NativeContactHistory(Vec<arkret_models_identity::WebvhHistory>);
impl arkret_identity::AuthorityDidHistoryResolver for NativeContactHistory {
    fn resolve_complete_history(
        &self,
        did: &Did,
    ) -> std::result::Result<
        arkret_models_identity::WebvhHistory,
        arkret_identity::AuthorityHistoryUnavailable,
    > {
        self.0
            .iter()
            .find(|h| &h.did == did)
            .cloned()
            .ok_or_else(|| arkret_identity::AuthorityHistoryUnavailable {
                message: "unrecognized live service DID".into(),
            })
    }
}
async fn native_contact_history(group: &TestServerGroup) -> Result<NativeContactHistory> {
    let mut histories = Vec::new();
    for index in [0, 1] {
        let server = group.server(index);
        histories.push(arkret_models_identity::WebvhHistory {
            did: server.service_did().clone(),
            entries: service_webvh_history(server).await?,
        });
    }
    Ok(NativeContactHistory(histories))
}
async fn submit_current_control(
    group: &TestServerGroup,
    request: &arkret::contact_operations::PeerContactSubmitRequestBody,
    idempotency_key: &arkret::IdempotencyKey,
) -> Result<arkret::contact_operations::PeerContactSubmitResponseBody> {
    let (status, body) = group
        .server(1)
        .signed_peer_post_with_idempotency_key(
            group.server(0),
            "/_arkret/peer/contacts",
            &arkret_canonical::canonical_json_bytes(request)?,
            group.server(1).service_id(),
            Some(idempotency_key.as_str()),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "native current control failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    Ok(serde_json::from_slice(&body)?)
}
async fn exercise_native_scope_aba_and_frozen_current(
    group: &TestServerGroup,
    alice: &TestActorClient,
    bob: &TestActorClient,
    alice_actor: &ActorId,
    bob_actor: &ActorId,
    bob_database: &str,
    alice_database: &str,
) -> Result<()> {
    use arkret::contact_operations::*;
    let before = bounded_contact_snapshot(bob_database).await?;
    let original: ContactPrivateState = serde_json::from_value(before)?;
    let direction = original
        .direction_actor(bob_actor)
        .context("Bob current direction missing")?;
    let old_grant = direction
        .scope_instances
        .iter()
        .find(|i| i.contact_scope == ContactScope::DirectMessage)
        .context("original DM grant missing")?
        .grant_event_ref
        .clone();
    let row = wait_contact(bob, alice_actor, ContactState::Accepted).await?;
    let removed = scope_update_contact(bob, &row, vec![]).await?;
    let ContactScopeUpdateResponseBody::Accepted {
        head_event_id: removed_head,
        revision: removed_revision,
    } = &removed
    else {
        bail!("scope result kind");
    };
    let peer = ContactPeer::Human {
        account_id: bob_actor.as_account_id().context("Bob is Human")?.clone(),
    };
    let requester = ContactPeer::Human {
        account_id: alice_actor
            .as_account_id()
            .context("Alice is Human")?
            .clone(),
    };
    let idempotency_key = arkret::IdempotencyKey::new(crate::harness::next_typed_id("idempotency"))
        .map_err(anyhow::Error::msg)?;
    let request = PeerContactSubmitRequestBody::CurrentRefresh {
        requester,
        trust_domain_id: group.server(1).trust_domain().clone(),
        initial_contact_round_digest: original
            .initial_identity
            .as_ref()
            .map(|i| i.round.contact_round_digest.clone()),
        known_revision: *removed_revision,
        grant_event_ids: vec![old_grant.clone()],
        contact_address: PeerContactAddress::for_recipient(
            peer,
            arkret_models_identity::ServiceResolutionCarrier::ResolutionUrl {
                resolution_url: group.server(1).url(
                    &arkret_models_identity::canonical_service_resolution_path(
                        group.server(1).service_id(),
                    ),
                ),
            },
        ),
    };
    ensure!(
        serde_json::to_value(&request)?
            .get("prior_mirror_receipt")
            .is_none(),
        "current depended on a mirror"
    );
    let frozen = submit_current_control(group, &request, &idempotency_key).await?;
    let histories = native_contact_history(group).await?;
    arkret::contact_authorization::verify_contact_current_refresh_response(
        &request,
        &frozen,
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::Timestamp::now(),
        &histories,
    )?;
    let PeerContactSubmitResponseBody::Control(
        PeerContactControlSubmitResponseBody::CurrentRefresh { material, .. },
    ) = &frozen
    else {
        bail!("current returned no material");
    };
    ensure!(
        material
            .current_proof
            .scope_instances
            .iter()
            .all(|i| i.contact_scope != ContactScope::DirectMessage),
        "removed scope stayed current"
    );
    let interval = material
        .historical_intervals
        .iter()
        .find(|i| {
            i.contact_scope == ContactScope::DirectMessage && i.grant.event().event_id == old_grant
        })
        .context("exact removed interval absent")?;
    ensure!(
        interval
            .closed_by
            .as_ref()
            .is_some_and(|op| &op.event().event_id == removed_head),
        "source did not certify the first actual close"
    );
    let row = wait_contact(bob, alice_actor, ContactState::Accepted).await?;
    let added = scope_update_contact(bob, &row, vec![ContactScope::DirectMessage]).await?;
    let ContactScopeUpdateResponseBody::Accepted {
        head_event_id: added_head,
        revision: added_revision,
    } = added
    else {
        bail!("readd scope kind");
    };
    let persisted: ContactPrivateState =
        serde_json::from_value(bounded_contact_snapshot(bob_database).await?)?;
    let added_proof = persisted
        .direction_actor(bob_actor)
        .context("readded direction missing")?;
    ensure!(
        added_proof.head_operation.revision() == added_revision
            && added_proof.head_operation.event().event_id == added_head,
        "readded scope differs from accepted head"
    );
    let dm = added_proof
        .scope_instances
        .iter()
        .find(|i| i.contact_scope == ContactScope::DirectMessage)
        .context("readded DM missing")?;
    ensure!(
        dm.grant_event_ref == added_head && dm.grant_event_ref != old_grant,
        "scope ABA reused its removed grant"
    );
    let replay = submit_current_control(group, &request, &idempotency_key).await?;
    ensure!(
        serde_json::to_value(&frozen)? == serde_json::to_value(&replay)?,
        "same current key renewed or reselected its source cut"
    );
    let mut tampered = frozen.clone();
    if let PeerContactSubmitResponseBody::Control(
        PeerContactControlSubmitResponseBody::CurrentRefresh { material, .. },
    ) = &mut tampered
    {
        material
            .historical_intervals
            .iter_mut()
            .find(|i| i.closed_by.is_some())
            .context("native first-close interval missing")?
            .closed_by = None;
    }
    ensure!(
        arkret::contact_authorization::verify_contact_current_refresh_response(
            &request,
            &tampered,
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::Timestamp::now(),
            &histories
        )
        .is_err(),
        "signed control did not cover the exact historical boundary"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let row = wait_contact(alice, bob_actor, ContactState::Accepted).await?;
        let peer_current: ContactPrivateState =
            serde_json::from_value(bounded_contact_snapshot(alice_database).await?)?;
        if row
            .bidirectional_scopes
            .contains(&ContactScope::DirectMessage)
            && peer_current.direction_actor(bob_actor).is_some_and(|d| {
                d.head_operation.revision() >= added_revision
                    && d.scope_instances.iter().any(|i| {
                        i.contact_scope == ContactScope::DirectMessage
                            && i.grant_event_ref == added_head
                    })
            })
        {
            break;
        }
        ensure!(Instant::now() < deadline, "readded scope did not converge");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

async fn assert_cross_station_consent_request(
    requester: &TestActorClient,
    source: &ActorId,
    holder: &TestActorClient,
    holder_account: &arkret_wire::AccountId,
) -> Result<()> {
    use arkret_models_collaboration::consent_operations::ConsentRequestRequestBody;
    use arkret_models_kernel::governance::holder_quarantine::HolderQuarantine;
    use arkret_wire::{AccountDataKey, ConsentRequestScope};

    use crate::scenarios::invite_service_fanout_live::account_data_row;

    let key = arkret_identifiers::new_prefixed_uuid7("consent:");
    let request = ConsentRequestRequestBody {
        holder_account_id: holder_account.clone(),
        consent_scope: ConsentRequestScope::VoiceCall,
    };
    let send = |body: &ConsentRequestRequestBody| {
        requester
            .post("/_arkret/self/consents/request")
            .header("Idempotency-Key", &key)
            .json(body)
    };
    let accepted = expect_json(send(&request), StatusCode::OK).await?;
    ensure!(
        accepted == serde_json::json!({}),
        "cross-station Consent result exposed the holder disposition"
    );
    let deadline = Instant::now() + Duration::from_secs(35);
    let first = loop {
        if let Ok(row) = account_data_row(holder, AccountDataKey::ACCOUNT_HOLDER_QUARANTINE).await {
            let cell: HolderQuarantine = serde_json::from_value(row.content.clone())?;
            cell.validate_holder(holder_account)?;
            if cell
                .live_consent_request(source, request.consent_scope)
                .is_some()
            {
                break row;
            }
        }
        ensure!(
            Instant::now() < deadline,
            "signed cross-station Consent did not reach the holder"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    ensure!(
        expect_json(send(&request), StatusCode::OK).await? == accepted,
        "exact Consent retry changed its opaque response"
    );
    let mut changed = request.clone();
    changed.consent_scope = ConsentRequestScope::Presence;
    let conflict = expect_json(send(&changed), StatusCode::CONFLICT).await?;
    ensure!(
        conflict["error_code"] == "duplicate_conflict"
            || conflict["type"]
                .as_str()
                .is_some_and(|value| value.ends_with("duplicate_conflict")),
        "changed Consent intent did not produce duplicate_conflict"
    );
    let replayed = account_data_row(holder, AccountDataKey::ACCOUNT_HOLDER_QUARANTINE).await?;
    ensure!(
        replayed.revision == first.revision && replayed.content == first.content,
        "Consent replay or key rebinding changed the holder quarantine"
    );

    let cell: HolderQuarantine = serde_json::from_value(first.content.clone())?;
    let entry = cell
        .live_consent_request(source, request.consent_scope)
        .context("queued Consent disappeared before dismissal")?;
    let dismiss = |revision: u64, idempotency_key: &str| {
        holder
            .post("/_arkret/self/account-data/entries/dismiss")
            .header("Idempotency-Key", idempotency_key)
            .json(
                &arkret_models_identity::StationCasEntryDismissRequestBody::HolderQuarantine {
                    dismiss_entry_key: entry.entry_digest.clone(),
                    expected_entry_revision: revision,
                },
            )
    };
    let stale = first
        .revision
        .checked_sub(1)
        .context("new quarantine has zero revision")?;
    let conflict = expect_json(
        dismiss(stale, &arkret_identifiers::new_prefixed_uuid7("dismiss:")),
        StatusCode::CONFLICT,
    )
    .await?;
    ensure!(
        conflict["current_revision"].as_str() == Some(first.revision.to_string().as_str())
            && conflict["account_data_key"] == AccountDataKey::ACCOUNT_HOLDER_QUARANTINE
            && conflict["current_entry"] == serde_json::to_value(&first)?
            && conflict["type"]
                .as_str()
                .is_some_and(|t| t.ends_with("cas_conflict")),
        "stale dismissal must return the holder's current entry"
    );
    let key = arkret_identifiers::new_prefixed_uuid7("dismiss:");
    let absent_key = arkret_identifiers::new_prefixed_uuid7("dismiss:");
    for retry_key in [&key, &key, &absent_key] {
        let response = dismiss(first.revision, retry_key).send().await?;
        ensure!(
            response.status() == StatusCode::NO_CONTENT && response.bytes().await?.is_empty(),
            "dismissal and its retries must return an empty 204"
        );
        let after = account_data_row(holder, AccountDataKey::ACCOUNT_HOLDER_QUARANTINE).await?;
        let updated: HolderQuarantine = serde_json::from_value(after.content)?;
        updated.validate_holder(holder_account)?;
        ensure!(
            after.revision == first.revision + 1
                && updated
                    .live_consent_request(source, request.consent_scope)
                    .is_none(),
            "dismissal failed to remove the request exactly once"
        );
    }
    Ok(())
}

fn human_founding_evidence<'a>(
    outcome: &'a DirectConversationResolveResponseBody,
    expected_round: &arkret_wire::Hash,
) -> Result<&'a arkret_models_collaboration::contact_operations::ContactRoundEvidenceBundle> {
    let DirectConversationResolveResponseBody::CreationRequired {
        next_founding_input,
    } = outcome
    else {
        bail!("confirmed human Contact lacks DC creation authority");
    };
    let DirectConversationFoundingAuthorityEvidence::Human {
        contact_round_evidence,
    } = &next_founding_input.founding_authority_evidence
    else {
        bail!("human Contact received non-Contact DC authority");
    };
    ensure!(
        &contact_round_evidence.contact_round_digest == expected_round,
        "DC founding material changed the accepted Contact round"
    );
    Ok(contact_round_evidence)
}

// Contact/DC §5.4: both human participants may submit to the same fixed G0.
fn assert_human_founding_inputs(
    alice: &DirectConversationResolveResponseBody,
    bob: &DirectConversationResolveResponseBody,
    expected_round: &arkret_wire::Hash,
) -> Result<()> {
    let left = human_founding_evidence(alice, expected_round)?;
    let right = human_founding_evidence(bob, expected_round)?;
    ensure!(
        left.initial_identity == right.initial_identity,
        "participants resolved different initial Contact identities"
    );
    Ok(())
}

pub async fn normal_round_crosses_two_stations() -> Result<()> {
    let Some(alice_database) = database(GROUP)? else {
        return Ok(());
    };
    let Some(bob_database) = database(GROUP)? else {
        return Ok(());
    };
    ensure!(
        alice_database.connect_url != bob_database.connect_url,
        "Contact Stations need distinct databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let station = |url: &str| {
        let mut env = station_env(url, &coauth);
        env.push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "true".to_owned()));
        env
    };
    let Some(mut group) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[
            station(&alice_database.connect_url),
            station(&bob_database.connect_url),
        ],
    )
    .await?
    else {
        return skip_or_fail(GROUP, "prebuilt Coland unavailable");
    };
    let (alice, alice_account) =
        standard_client(group.server(0), &coauth, "contact-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) =
        standard_client(group.server(1), &coauth, "contact-bob", BOB_DEVICE).await?;
    let alice_actor = ActorId::account(alice_account.clone());
    assert_cross_station_consent_request(&alice, &alice_actor, &bob, &bob_account).await?;
    let locator = issued_locator(&bob).await?;
    ensure!(
        locator.account_id == bob_account,
        "locator names another holder"
    );
    let receipt = alice
        .request_contact_with_peer(
            ContactPeer::Human {
                account_id: bob_account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: locator,
            },
        )
        .await?;
    let alice_actor = ActorId::account(alice_account);
    let incoming = wait_contact(&bob, &alice_actor, ContactState::PendingIncoming).await?;
    ensure!(
        incoming.request_event_ref.as_ref() == Some(&receipt.0.event_id),
        "peer mirror changed the exact request Event ref"
    );
    bob.accept_contact(&alice).await?;
    let bob_actor = ActorId::account(bob_account);
    let alice_row = wait_contact(&alice, &bob_actor, ContactState::Accepted).await?;
    let bob_row = wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;
    let alice_round = alice_row
        .next_prepare_input
        .context("requester has no confirmed round input")?;
    let bob_round = bob_row
        .next_prepare_input
        .context("responder has no confirmed round input")?;
    ensure!(
        alice_round.contact_round_digest == bob_round.contact_round_digest,
        "both Stations installed different Contact rounds"
    );

    // Reopen both service processes before they reissue DC authority. The
    // historical assertion-key cache is empty after restart, so the founder
    // must resolve and verify the durable bilateral Contact evidence again.
    group.server_mut(0).restart_external_process().await?;
    group.server_mut(1).restart_external_process().await?;
    let alice_after_restart = wait_contact(&alice, &bob_actor, ContactState::Accepted).await?;
    let bob_after_restart = wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;
    ensure!(
        alice_after_restart
            .next_prepare_input
            .as_ref()
            .context("restarted requester has no confirmed round input")?
            .contact_round_digest
            == alice_round.contact_round_digest
            && bob_after_restart
                .next_prepare_input
                .as_ref()
                .context("restarted responder has no confirmed round input")?
                .contact_round_digest
                == alice_round.contact_round_digest,
        "restart changed the accepted Contact round"
    );
    let alice_resolve = alice
        .sdk()
        .direct_conversation_resolve(&DirectConversationResolveRequestBody {
            peer: ContactPeer::Human {
                account_id: bob_actor
                    .as_account_id()
                    .context("Bob is not an Account")?
                    .clone(),
            },
        })
        .await?;
    let bob_resolve = bob
        .sdk()
        .direct_conversation_resolve(&DirectConversationResolveRequestBody {
            peer: ContactPeer::Human {
                account_id: alice_actor
                    .as_account_id()
                    .context("Alice is not an Account")?
                    .clone(),
            },
        })
        .await?;
    assert_human_founding_inputs(
        &alice_resolve,
        &bob_resolve,
        &alice_round.contact_round_digest,
    )?;
    exercise_native_scope_aba_and_frozen_current(
        &group,
        &alice,
        &bob,
        &alice_actor,
        &bob_actor,
        &bob_database.connect_url,
        &alice_database.connect_url,
    )
    .await?;
    Ok(())
}

/// Production signer rotation is exercised through the existing Contact
/// request receipt carrier on both sides of a real WebVH successor.
pub async fn old_and_new_contact_signatures_survive_cold_peer_restart() -> Result<()> {
    const ROTATION_GROUP: &str = "contact-signer-rotation-live";
    let Some(alice_database) = database(ROTATION_GROUP)? else {
        return Ok(());
    };
    let Some(bob_database) = database(ROTATION_GROUP)? else {
        return Ok(());
    };
    ensure!(
        alice_database.connect_url != bob_database.connect_url,
        "Stations need separate databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let station = |url: &str| station_env(url, &coauth);
    let Some(mut group) = TestServerGroup::try_multi_external_with_node_envs(
        ROTATION_GROUP,
        &[
            station(&alice_database.connect_url),
            station(&bob_database.connect_url),
        ],
    )
    .await?
    else {
        return skip_or_fail(ROTATION_GROUP, "prebuilt Coland unavailable");
    };
    let (alice, alice_account) =
        standard_client(group.server(0), &coauth, "rotation-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) =
        standard_client(group.server(1), &coauth, "rotation-bob", BOB_DEVICE).await?;
    let alice_actor = ActorId::account(alice_account.clone());
    let bob_actor = ActorId::account(bob_account.clone());
    let old_receipt = alice
        .request_contact_with_peer(
            ContactPeer::Human {
                account_id: bob_account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: issued_locator(&bob).await?,
            },
        )
        .await?;
    let old_receipt = stored_receipt(&alice_database.connect_url, old_receipt).await?;
    wait_contact(&bob, &alice_actor, ContactState::PendingIncoming)
        .await
        .context("old-signer Contact request did not arrive at Bob")?;
    bob.accept_contact(&alice).await?;
    wait_contact(&alice, &bob_actor, ContactState::Accepted).await?;
    wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;

    let (new_seed_base64, _) = test_service_signing_key("contact-signer-rotation-new");
    group
        .server_mut(0)
        .restart_external_process_with_station_signing_key(&new_seed_base64)
        .await?;
    let history = service_webvh_history(group.server(0)).await?;
    ensure!(
        history.len() == 2,
        "signer rotation must add exactly one WebVH successor"
    );
    let version_created_at = history[1]["versionTime"]
        .as_str()
        .context("rotation omitted versionTime")?
        .parse::<arkret_canonical::Timestamp>()?;
    group.server_mut(1).restart_external_process().await?;
    wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;

    let (carol, carol_account) =
        standard_client(group.server(1), &coauth, "rotation-carol", CAROL_DEVICE).await?;
    let new_receipt = alice
        .request_contact_with_peer(
            ContactPeer::Human {
                account_id: carol_account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: issued_locator(&carol).await?,
            },
        )
        .await?;
    let new_receipt = stored_receipt(&alice_database.connect_url, new_receipt).await?;
    ensure!(
        new_receipt.core.accepted_at >= version_created_at,
        "new Contact evidence precedes the signer successor's effective time"
    );
    wait_contact(&carol, &alice_actor, ContactState::PendingIncoming)
        .await
        .context("new-signer Contact request did not arrive at Carol")?;
    carol.accept_contact(&alice).await?;
    group.server_mut(1).restart_external_process().await?;
    wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;
    wait_contact(&carol, &alice_actor, ContactState::Accepted).await?;

    let did = group.server(0).service_did();
    let old_key = receipt_key_at(did, &history, &old_receipt)?;
    let new_key = receipt_key_at(did, &history, &new_receipt)?;
    ensure!(
        old_key != new_key,
        "Contact signer did not change after the real successor"
    );
    arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
        &old_receipt,
        &old_receipt.core.request_event_ref,
        &old_key,
    )?;
    arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
        &new_receipt,
        &new_receipt.core.request_event_ref,
        &new_key,
    )?;
    ensure!(
        arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
            &old_receipt,
            &old_receipt.core.request_event_ref,
            &new_key,
        )
        .is_err(),
        "old Contact evidence validated with the new assertion key"
    );
    ensure!(
        arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
            &new_receipt,
            &new_receipt.core.request_event_ref,
            &old_key,
        )
        .is_err(),
        "new Contact evidence validated with the old assertion key"
    );
    ensure!(
        validate_webvh_history_at(did, &history[1..], old_receipt.core.accepted_at).is_err(),
        "a partial history was accepted as old signer evidence"
    );
    let mut wrong_method = new_receipt.clone();
    wrong_method.signature.verification_method =
        DidUrl::new(format!("{did}#missing")).map_err(anyhow::Error::msg)?;
    ensure!(
        receipt_key_at(did, &history, &wrong_method).is_err(),
        "an unregistered Contact verification method was selected"
    );
    let mut tampered = new_receipt.clone();
    let mut bytes = arkret_canonical::base64url_decode(tampered.signature.signature.as_str())?;
    bytes[0] ^= 1;
    tampered.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(bytes))
            .map_err(anyhow::Error::msg)?;
    ensure!(
        arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
            &tampered,
            &tampered.core.request_event_ref,
            &new_key,
        )
        .is_err(),
        "tampered Contact receipt signature was accepted"
    );
    Ok(())
}

pub async fn concurrent_requests_complete_priority_round() -> Result<()> {
    let Some(alice_database) = database("contact-priority-live")? else {
        return Ok(());
    };
    let Some(bob_database) = database("contact-priority-live")? else {
        return Ok(());
    };
    ensure!(
        alice_database.connect_url != bob_database.connect_url,
        "priority Stations need distinct databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let station = |url: &str| {
        let mut env = station_env(url, &coauth);
        env.push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "true".to_owned()));
        env
    };
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        "contact-priority-live",
        &[
            station(&alice_database.connect_url),
            station(&bob_database.connect_url),
        ],
    )
    .await?
    else {
        return skip_or_fail("contact-priority-live", "prebuilt Coland unavailable");
    };
    let (alice, alice_account) =
        standard_client(group.server(0), &coauth, "priority-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) =
        standard_client(group.server(1), &coauth, "priority-bob", BOB_DEVICE).await?;
    let alice_locator = issued_locator(&alice).await?;
    let bob_locator = issued_locator(&bob).await?;
    ensure!(
        alice_locator.account_id == alice_account && bob_locator.account_id == bob_account,
        "priority locators changed participant Accounts"
    );
    let (alice_result, bob_result) = tokio::join!(
        alice.request_contact_with_peer(
            ContactPeer::Human {
                account_id: bob_account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: bob_locator,
            },
        ),
        bob.request_contact_with_peer(
            ContactPeer::Human {
                account_id: alice_account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: alice_locator,
            },
        )
    );
    let alice_receipt = alice_result?;
    let bob_receipt = bob_result?;
    ensure!(
        alice_receipt.0.event_id != bob_receipt.0.event_id,
        "priority requests have the same Event ref"
    );
    let alice_actor = ActorId::account(alice_account.clone());
    let bob_actor = ActorId::account(bob_account.clone());
    if arkret_models_collaboration::contact_operations::contact_outgoing_has_priority(
        &alice_actor,
        &bob_actor,
    )? {
        wait_contact(&bob, &alice_actor, ContactState::PendingIncoming).await?;
        wait_contact(&alice, &bob_actor, ContactState::PendingOutgoing).await?;
        bob.accept_contact(&alice).await?;
    } else {
        wait_contact(&alice, &bob_actor, ContactState::PendingIncoming).await?;
        wait_contact(&bob, &alice_actor, ContactState::PendingOutgoing).await?;
        alice.accept_contact(&bob).await?;
    }
    let alice_row = wait_contact(
        &alice,
        &ActorId::account(bob_account.clone()),
        ContactState::Accepted,
    )
    .await?;
    let bob_row = wait_contact(
        &bob,
        &ActorId::account(alice_account.clone()),
        ContactState::Accepted,
    )
    .await?;
    let alice_round = alice_row
        .next_prepare_input
        .as_ref()
        .context("priority initiator has no confirmed round input")?;
    let bob_round = bob_row
        .next_prepare_input
        .as_ref()
        .context("priority receiver has no confirmed round input")?;
    ensure!(
        alice_round.contact_round_digest == bob_round.contact_round_digest,
        "priority Stations installed different Contact rounds"
    );
    // Accepted list rows do not imply both participants have fresh
    // source attestations. Resolve can request the missing current material
    // and return the specified temporary state (Contact/DC sections 3.2, 9.1).
    // Poll only these reads within the existing Contact convergence budget;
    // never resubmit a signed request or transfer authority on timeout.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let alice_resolve = alice
            .sdk()
            .direct_conversation_resolve(&DirectConversationResolveRequestBody {
                peer: ContactPeer::Human {
                    account_id: bob_account.clone(),
                },
            })
            .await?;
        let bob_resolve = bob
            .sdk()
            .direct_conversation_resolve(&DirectConversationResolveRequestBody {
                peer: ContactPeer::Human {
                    account_id: alice_account.clone(),
                },
            })
            .await?;
        let mut pending = false;
        for outcome in [&alice_resolve, &bob_resolve] {
            match outcome {
                DirectConversationResolveResponseBody::TemporarilyUnavailable { .. } => {
                    pending = true
                }
                _ => {
                    human_founding_evidence(outcome, &alice_round.contact_round_digest)?;
                }
            }
        }
        if !pending {
            assert_human_founding_inputs(
                &alice_resolve,
                &bob_resolve,
                &alice_round.contact_round_digest,
            )?;
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "priority current material did not converge"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tombstone_contact(&alice, &alice_row).await?;
    wait_contact(
        &alice,
        &ActorId::account(bob_account.clone()),
        ContactState::Tombstoned,
    )
    .await?;
    wait_contact(
        &bob,
        &ActorId::account(alice_account.clone()),
        ContactState::Tombstoned,
    )
    .await?;
    Ok(())
}

// Inspect the actual bounded PG row; this is not a synthetic history fixture.
async fn bounded_contact_snapshot(url: &str) -> Result<serde_json::Value> {
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut client = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = client.query_one("SELECT current_state::text FROM contacts", &[])?;
        let current: serde_json::Value = serde_json::from_str(&row.get::<_, String>(0))?;
        let directions = current["directions"]
            .as_array()
            .context("current directions missing")?;
        ensure!(
            directions.len() == 2,
            "both current directions are required"
        );
        for direction in directions {
            ensure!(
                direction["scope_instances"]
                    .as_array()
                    .context("scope instances absent")?
                    .len()
                    <= 5
                    && direction["scope_grants"]
                        .as_array()
                        .context("scope origins absent")?
                        .len()
                        <= 5,
                "current material grew with history"
            );
        }
        ensure!(
            serde_json::to_vec(&current)?.len() <= 2 * 1024 * 1024,
            "current exceeds wire hard limit"
        );
        Ok(current)
    })
    .await?
}
async fn clear_verified_contact_cache(url: &str, local: &ActorId) -> Result<()> {
    let (url, local) = (url.to_owned(), serde_json::to_string(local)?);
    tokio::task::spawn_blocking(move ||->Result<()>{
        let mut client=postgres::Client::connect(&url,postgres::NoTls)?;
        client.batch_execute("DELETE FROM contact_verified_mirrors")?;
        // Drop only foreign leases. Immutable original heads and durable
        // observation floors remain, as after loss of a verified mirror cache.
        client.execute("UPDATE contacts SET current_state=jsonb_set(current_state,'{directions}',(SELECT jsonb_agg(CASE WHEN d#>'{head_operation,signed_event,actor_id}'=$1::text::jsonb THEN d ELSE d-'current_proof' END) FROM jsonb_array_elements(current_state->'directions') d)),contact_round_evidence=NULL",&[&local])?;
        Ok(())
    }).await?
}

pub async fn current_recovery_and_long_history(cross_station: bool) -> Result<()> {
    let name = if cross_station {
        "contact-current-cross-live"
    } else {
        "contact-current-local-live"
    };
    let alice_database = database(name)?.context("current requires PostgreSQL")?;
    let bob_database = database(name)?.context("current requires PostgreSQL")?;
    if cross_station {
        ensure!(
            alice_database.connect_url != bob_database.connect_url,
            "current Stations require independent databases"
        );
    }
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let mut envs = vec![station_env(&alice_database.connect_url, &coauth)];
    if cross_station {
        envs.push(station_env(&bob_database.connect_url, &coauth));
    }
    let mut group = TestServerGroup::try_multi_external_with_node_envs(name, &envs)
        .await?
        .context("current requires native Coland")?;
    let (mut alice, alice_account) =
        standard_client(group.server(0), &coauth, "current-alice", ALICE_DEVICE).await?;
    let (mut bob, bob_account) = standard_client(
        group.server(usize::from(cross_station)),
        &coauth,
        "current-bob",
        BOB_DEVICE,
    )
    .await?;
    let alice_actor = ActorId::account(alice_account.clone());
    let bob_actor = ActorId::account(bob_account.clone());
    let peer = ContactPeer::Human {
        account_id: bob_account.clone(),
    };
    let total = if cross_station { 66 } else { 3 };
    // A locator is reusable until expiry or explicit revocation. The live
    // outbox cadence makes 66 rounds exceed the default 15-minute lifetime;
    // request the existing v1 one-hour maximum for this long fixture.
    let locator = issued_locator_with_ttl(&bob, 3600).await?;
    // Retain the first accepted command byte-for-byte across the later
    // tombstone. Retrying must never reselect mutable Contact state.
    let mut frozen_request: Option<(
        arkret::contact_operations::ContactOperationRequestBody,
        arkret::contact_operations::ContactRequestResponseBody,
    )> = None;
    let mut initial_identity = None;
    let mut previous_revisions = std::collections::BTreeMap::new();
    let mut authenticated_at = Instant::now();
    for round in 0..total {
        // Reauthenticate the long fixture through the existing mock issuer
        // ledger. Never extend the predecessor grant or production expiry.
        if authenticated_at.elapsed() >= Duration::from_secs(240) {
            alice = group
                .server(0)
                .reissue_mock_native_host_session(&alice, &coauth)
                .await?;
            bob = group
                .server(usize::from(cross_station))
                .reissue_mock_native_host_session(&bob, &coauth)
                .await?;
            authenticated_at = Instant::now();
            eprintln!("current live: reauthenticated the same accepted Account/Device");
        }
        if round > 0 {
            let current = wait_contact(&alice, &bob_actor, ContactState::Accepted).await?;
            tombstone_contact(&alice, &current).await?;
            wait_contact(&bob, &alice_actor, ContactState::Tombstoned).await?;
            if round == 1
                && let Some((request, original)) = &frozen_request
            {
                let replay = alice
                    .sdk()
                    .contacts_request(&alice.verify_publication(request.clone())?)
                    .await?;
                ensure!(
                    serde_json::to_value(original)? == serde_json::to_value(replay)?,
                    "signed request retry reselected mutable server state"
                );
                let mut changed = request.clone();
                changed.introduction_evidence = Some(ContactIntroductionEvidence::ExplicitAddress);
                let response = crate::harness::send_recorded(
                    alice
                        .post("/_arkret/self/contacts/request")
                        .header("Idempotency-Key", changed.signed_event.event_id.as_str())
                        .json(&changed),
                )
                .await?;
                ensure!(
                    response.status == StatusCode::CONFLICT
                        && serde_json::from_value::<arkret_wire::Problem>(response.json()?)?
                            .error_code()
                            == Some(arkret_wire::ErrorCode::DuplicateConflict),
                    "changed introduction reused a frozen request: {}",
                    response.context()
                );
            }
        }
        ensure!(
            arkret_canonical::Timestamp::now() < locator.expires_at,
            "fixture locator expired before live round {round}"
        );
        if !cross_station && round == 0 {
            let alice_locator = issued_locator(&alice).await?;
            // Both requests remain unconsumed. The distinct-Station case
            // separately exercises simultaneous HTTP writers; here the same
            // pair row may legitimately refuse a stale row revision.
            let request = alice.signed_contact_request(
                alice.contact_prestate(peer.clone()).await?,
                ContactIntroductionEvidence::LocatorRef {
                    principal_locator: locator.clone(),
                },
            )?;
            let accepted = alice
                .sdk()
                .contacts_request(&alice.verify_publication(request.clone())?)
                .await?;
            ensure!(
                matches!(
                    accepted,
                    arkret::contact_operations::ContactRequestResponseBody::Accepted { .. }
                ),
                "initial request was not accepted"
            );
            frozen_request = Some((request, accepted));
            bob.request_contact_with_peer(
                ContactPeer::Human {
                    account_id: alice_account.clone(),
                },
                ContactIntroductionEvidence::LocatorRef {
                    principal_locator: alice_locator,
                },
            )
            .await?;
        } else {
            alice
                .request_contact_with_peer(
                    peer.clone(),
                    ContactIntroductionEvidence::LocatorRef {
                        principal_locator: locator.clone(),
                    },
                )
                .await?;
            wait_contact(&bob, &alice_actor, ContactState::PendingIncoming).await?;
            bob.accept_contact(&alice).await?;
        }
        wait_contact(&alice, &bob_actor, ContactState::Accepted).await?;
        wait_contact(&bob, &alice_actor, ContactState::Accepted).await?;
        let current = bounded_contact_snapshot(&alice_database.connect_url).await?;
        let identity = current["initial_identity"].clone();
        if let Some(initial) = &initial_identity {
            ensure!(
                initial == &identity,
                "recontact changed the fixed first identity"
            );
        } else {
            initial_identity = Some(identity);
        }
        for direction in current["directions"]
            .as_array()
            .context("directions absent")?
        {
            let op = &direction["head_operation"];
            let holder = op["signed_event"]["actor_id"].to_string();
            let revision = op["signed_event"]["payload"]["revision"]
                .as_u64()
                .context("lifetime revision absent")?;
            if let Some(previous) = previous_revisions.insert(holder, revision) {
                ensure!(
                    revision > previous,
                    "operation revision reset across recontact"
                );
            }
        }
        if round == 1 || (cross_station && (round == 32 || round == 64)) {
            clear_verified_contact_cache(&alice_database.connect_url, &alice_actor).await?;
            group.server_mut(0).restart_external_process().await?;
            if cross_station {
                group.server_mut(1).restart_external_process().await?;
            }
            let deadline = Instant::now() + Duration::from_secs(90);
            loop {
                let result = alice
                    .sdk()
                    .direct_conversation_resolve(&DirectConversationResolveRequestBody {
                        peer: peer.clone(),
                    })
                    .await;
                if matches!(
                    result,
                    Ok(DirectConversationResolveResponseBody::CreationRequired { .. })
                        | Ok(DirectConversationResolveResponseBody::AwaitingFounder { .. })
                ) {
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "bounded current did not recover after a cold start without mirror: {result:?}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let recovered = bounded_contact_snapshot(&alice_database.connect_url).await?;
            ensure!(
                Some(&recovered["initial_identity"]) == initial_identity.as_ref(),
                "recovery replaced fixed founding identity"
            );
        }
        eprintln!(
            "current live cross_station={cross_station}: completed round {}/{total}",
            round + 1
        );
    }
    Ok(())
}
