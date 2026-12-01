//! A since-join recipient can receive one original DEK from a partially
//! authorized epoch, even though its winning Add has already closed that epoch.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{HistoryGrant, HistoryGrantEntry, HistoryKeySelector, HistoryRequest};

use super::*;

fn sealed_entry(
    request: &arkret_wire::Event,
    selector: HistoryKeySelector,
    secret: &[u8],
) -> Result<HistoryGrant> {
    let body = request.as_mls_history_request()?;
    let mut grant = HistoryGrant {
        recipient: body.recipient,
        recipient_key_event_ref: request.event_id.clone(),
        recipient_hpke_key_base64url: body.recipient_hpke_key_base64url,
        history_cut: body.history_cut,
        expires_at: body.expires_at,
        entries: Vec::new(),
        sealed_list_titles_base64url: None,
    };
    let sealed_key_base64url =
        arkret_crypto::content_history::seal_history_key(&grant, &selector, secret)?;
    grant.entries.push(HistoryGrantEntry {
        selector,
        sealed_key_base64url,
    });
    Ok(grant)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify(
    issuer: &Member,
    recipient: &Member,
    prior_group: &ArkretMlsGroup,
    joined: &ArkretMlsGroup,
    closure: &CommittedEventFullView,
    pre_join: &EventId,
    post_join: &EventId,
    database: &str,
) -> Result<()> {
    let realm = &closure.event.realm_id;
    let cut = arkret_wire::CommittedEventRef {
        event_id: closure.event.event_id.clone(),
        commit_id: closure.commit.commit_id.clone(),
        stream_ref: closure.commit.stream_ref.clone(),
        stream_position: closure.commit.stream_position,
    };
    let hpke = arkret_crypto::hpke::generate_x25519_keypair()?;
    let body = HistoryRequest {
        recipient: joined.local_content_endpoint()?,
        recipient_hpke_key_base64url: arkret_canonical::base64url_encode(hpke.public_key()),
        history_cut: cut.clone(),
        expires_at: arkret_canonical::normalize_timestamp_canonical(
            chrono::Utc::now() + chrono::Duration::minutes(10),
        ),
        current_list_space_ids: None,
    };
    let request = recipient
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsHistoryRequest.as_str(),
            mls::canonical(serde_json::to_value(&body)?)?,
        )
        .await?;
    let pending = garth::mls::content_history::PendingHistoryRequest::new(
        request.clone(),
        hpke.private_key(),
    )?;
    let admitted = human::submit_and_expect_commit(
        &recipient.client,
        &recipient.account,
        recipient.device.as_str(),
        &request,
    )
    .await?;
    let at_issuer = accepted_full_view(&issuer.client, &request.event_id).await?;
    ensure!(at_issuer.event == request && at_issuer.commit == admitted);
    let author = async |grant: &HistoryGrant| -> Result<arkret_wire::Event> {
        issuer
            .client
            .author_event(
                realm.as_str(),
                EventKind::MlsHistoryGrant.as_str(),
                mls::canonical(serde_json::to_value(grant)?)?,
            )
            .await
    };
    let refused = async |grant: &HistoryGrant| -> Result<()> {
        let event = author(grant).await?;
        let (status, problem) = mls::post_json_at(
            &issuer.client,
            "/_arkret/self/events",
            &crate::publication::initial_submission(event.clone(), "")?,
        )
        .await?;
        ensure!(
            matches!(
                status,
                reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::CONFLICT
            ),
            "invalid historical disclosure received {status}: {problem}"
        );
        ensure!(occurrences(database, &event.event_id).await? == (0, 0));
        Ok(())
    };
    for id in [pre_join, post_join] {
        let source = accepted_full_view(&issuer.client, id).await?;
        let message = source.event.as_message_create()?;
        let envelope = message
            .encrypted_content
            .context("original encrypted body")?;
        let material = crate::harness::content::original_material(
            &issuer.client,
            prior_group,
            &source.event,
            &envelope,
        )
        .await?;
        let context = &material.content_context;
        let root = prior_group.export_content_root(&context.root_context)?;
        let key = arkret_crypto::content_history::derive_content_key(&root, context)?;
        let selector = HistoryKeySelector::ContentKey {
            source_event_ref: id.clone(),
            content_path: "/payload/encrypted_content".into(),
        };
        let grant = sealed_entry(&request, selector, key.as_ref())?;
        if id == pre_join {
            refused(&grant).await?;
            continue;
        }
        let whole_epoch = sealed_entry(
            &request,
            HistoryKeySelector::EpochRoot {
                root_context: context.root_context.clone(),
                root_ref: context.root_ref.clone(),
                closed_epoch_cut: cut.clone(),
            },
            root.expose(),
        )?;
        refused(&whole_epoch).await?;
        let event = author(&grant).await?;
        let commit = human::submit_and_expect_commit(
            &issuer.client,
            &issuer.account,
            issuer.device.as_str(),
            &event,
        )
        .await?;
        let received = accepted_full_view(&recipient.client, &event.event_id).await?;
        ensure!(received.event == event && received.commit == commit);
        let grant = received.event.as_mls_history_grant()?;
        let key = pending.open_entry(&grant, &grant.entries[0], chrono::Utc::now())?;
        let received_source = accepted_full_view(&recipient.client, id).await?;
        ensure!(received_source == source);
        let envelope = received_source
            .event
            .as_message_create()?
            .encrypted_content
            .context("received original body")?;
        let winning = accepted_full_view(&recipient.client, &closure.event.event_id).await?;
        ensure!(&winning == closure);
        let transition = winning.event.as_mls_commit()?;
        let mut previous = crate::harness::content::root_context(
            &recipient.client,
            joined,
            &winning.event.event_id,
        )
        .await?;
        ensure!(previous.epoch == transition.next_epoch());
        previous.epoch = transition.previous_epoch();
        previous.group_state_ref = transition.base_group_state_ref().clone();
        ensure!(envelope.encryption_context.group_state_ref() == &previous.group_state_ref);
        let recipient_material = arkret_models_crypto::EventContentMaterial::from_original(
            &received_source.event,
            &envelope,
            previous,
            joined.original_content_endpoint(&received_source.event)?,
        )?;
        let domain = String::from_utf8(arkret_models_crypto::mls_basic_credential_identity(
            received_source.event.actual_signer(),
        )?)?;
        let header = envelope.reconstruct_pre_encryption_header(
            arkret::EncryptedPayloadScheme::EpochContentAead,
            received_source.event.scope_ref.clone(),
            EventKind::MessageCreate.as_str(),
            domain,
            None,
            recipient_material,
        )?;
        let decoded = arkret_crypto::content_history::open_content_from_granted_key(
            key.as_slice().try_into()?,
            &header,
            &envelope.ciphertext,
        )?;
        ensure!(
            decoded
                == arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(
                    "governor to retained member joined without a leaf"
                ))?
        );
    }
    Ok(())
}
