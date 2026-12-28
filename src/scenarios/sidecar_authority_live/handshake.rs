//! Pending Welcome reads permit only the winning Add and its creation anchor.
use arkret_wire::{AccountId, CommittedEventFullView, CommittedEventView, RequestId};

use super::*;
use crate::scenarios::agent_runtime_live::{AgentRuntimeSession, unique_uuid7};

pub(super) async fn verify_pending_signers(
    station: &crate::harness::ArkretServer,
    controller: &Member,
    agent: &AgentRuntimeSession,
    add: &CommittedEventFullView,
    attach: &arkret_wire::Event,
) -> Result<()> {
    let stream = &add.commit.stream_ref;
    let realm = stream.realm_id().context("private Realm")?;
    let query = StreamScanRequestBody {
        stream_ref: stream.clone(),
        direction: StreamScanDirection::After(None),
        limit: 50,
    };
    let page = controller.client.sdk().scan_commit_stream(&query).await?;
    page.validate_for_request(&query)?;
    let position = |index: u64| {
        page.committed_events
            .iter()
            .find_map(|entry| match entry {
                CommittedEventView::Full(row) if row.commit.stream_position == index => Some(row),
                _ => None,
            })
            .context("missing private controller original")
    };
    let create = position(0)?;
    let main = position(1)?;
    let genesis = position(2)?;
    let private = position(add.commit.stream_position + 1)?;
    ensure!(create.event.event_id == realm.event_id() && private.event == *attach);
    let http = agent.runtime.sdk();
    ensure!(
        http.realm_state_snapshot_head(stream).await.is_err(),
        "pending Agent acquired a snapshot"
    );
    let notary = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: station
            .federation_signing_key()?
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    // The controller supplies negative controls. Only exact Agent GETs may
    // supply the two selectors for which a resolved answer is expected.
    let mut original = Vec::new();
    for expected in [create, add] {
        let CommittedEventView::Full(row) =
            http.committed_event_get(&expected.event.event_id).await?
        else {
            bail!("handshake original withheld")
        };
        row.validate_shape()?;
        ensure!(row.event == expected.event && row.commit == expected.commit);
        let signature = &row.commit.signature;
        ensure!(
            &arkret_identity::verification_method_did(signature.verification_method.as_str())?
                == station.service_did()
        );
        arkret_signatures::detached_object::verify_detached_object_signature(
            signature,
            &arkret_canonical::unsigned_value(&row.commit, &["signature"])?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &notary,
        )?;
        original.push(row);
    }
    let payload = ("include_payload", true);
    let signatures = ("include_authority_signatures", true);
    let full = [payload, signatures];
    for (row, flags) in [
        (main, full.as_slice()),
        (genesis, &full),
        (private, &full),
        (&original[0], &[payload]),
        (&original[0], &[signatures]),
        (&original[1], &[payload]),
        (&original[1], &[signatures]),
    ] {
        let path = format!("/_arkret/self/committed-events/{}", row.event.event_id);
        crate::harness::expect_api_error(
            agent.runtime.get(&path).query(flags),
            reqwest::StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::NOT_FOUND,
        )
        .await?;
    }

    let mut swapped = original[1].clone();
    swapped.commit.commit_id = create.commit.commit_id.clone();
    let slots = [
        (main, false),
        (&original[1], true),
        (genesis, false),
        (&original[0], true),
        (private, false),
        (&swapped, false),
    ];
    let mut batch = signer_query(&agent.agent_account, slots[0].0)?;
    for (row, _) in &slots[1..] {
        batch
            .queries
            .extend(signer_query(&agent.agent_account, row)?.queries);
    }
    for _ in 0..2 {
        let response = http.signer_keys_query(&batch).await?;
        response.validate_for_request(&batch)?;
        ensure!(response.resolutions.len() == slots.len());
        for ((row, allowed), answer) in slots.iter().zip(&response.resolutions) {
            if !allowed {
                ensure!(
                    matches!(answer, arkret::SignerKeyResolution::Unavailable { .. }),
                    "batch leaked a non-handshake signer"
                );
                continue;
            }
            let arkret::SignerKeyResolution::HistoricalResolved { key, .. } = answer else {
                bail!(
                    "missing historical signer at position {}",
                    row.commit.stream_position
                )
            };
            let proof = row
                .event
                .producer_proof
                .as_ref()
                .context("unsigned handshake event")?;
            arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
                proof,
                &arkret_signatures::EventProofBuilder::new().envelope_bytes(&row.event)?,
                &row.event.actor_id,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: arkret::base64url_decode(key.public_key_base64url.as_str().as_bytes())?,
                },
                row.event.event_id.digest_suite_code().digest_suite(),
            )?;
        }
    }
    ensure!(
        http.realm_state_snapshot_head(stream).await.is_err(),
        "verification granted a snapshot"
    );
    Ok(())
}

pub(crate) fn signer_query(
    account: &AccountId,
    full: &CommittedEventFullView,
) -> Result<arkret::SignerKeysQueryRequestBody> {
    let proof = full
        .event
        .producer_proof
        .as_ref()
        .context("unsigned private event")?;
    let device = full
        .event
        .account_device_producer()?
        .context("missing controller device")?;
    Ok(arkret::SignerKeysQueryRequestBody {
        known_endpoint_bundle_refs: Vec::new(),
        request_id: RequestId::new(format!("ak:request:{}", unique_uuid7()))?,
        stream_ref: full.commit.stream_ref.clone(),
        recipient_account_id: Some(account.clone()),
        recipient_actor_id: None,
        queries: vec![arkret::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret::HistoricalSignerKeyQuerySender::AccountDevice {
                actor: full.event.actor_id.clone(),
                device_id: device.device_id,
                verification_method: proof.verification_method.clone(),
                committed_event_ref: arkret::HistoricalTargetRef {
                    event_id: full.event.event_id.clone(),
                    commit_id: full.commit.commit_id.clone(),
                    stream_position: full.commit.stream_position,
                },
            },
        }],
    })
}
