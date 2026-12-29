//! Opaque locator lifecycle and the actual Station acceptance signature.

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::invite_addressing::*;
use arkret_signatures::PublicKeyMaterial;
use reqwest::{Response, StatusCode};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::harness::{ArkretServer, CanonicalJsonBody, TestActorClient};

async fn private_json<T: serde::de::DeserializeOwned>(response: Response) -> Result<T> {
    if response.status() != StatusCode::OK {
        anyhow::bail!("locator command failed: {}", response.status());
    }
    ensure!(
        response
            .headers()
            .get("cache-control")
            .context("locator cache control")?
            == "private, no-store",
        "locator command allowed secret caching"
    );
    Ok(response.json().await?)
}

async fn resolve(station: &ArkretServer, token: &str) -> Result<Response> {
    Ok(station
        .http()
        .post(station.url("/_arkret/open/invite-locators/resolve"))
        .canonical_json(&InviteLocatorResolveRequestBody::new(token))?
        .send()
        .await?)
}

async fn fingerprint(response: Response) -> Result<(StatusCode, String, Value)> {
    let status = response.status();
    let content = response
        .headers()
        .get("content-type")
        .context("locator refusal content-type")?
        .to_str()?
        .to_owned();
    let mut value = response.json::<Value>().await?;
    let _: arkret_wire::Problem = serde_json::from_value(value.clone())?;
    value
        .as_object_mut()
        .context("locator refusal object")?
        .remove("instance");
    Ok((status, content, value))
}

fn verify(
    station: &ArkretServer,
    holder: &TestActorClient,
    issue: &InviteLocatorIssueResponseBody,
    locator: &PrincipalLocator,
) -> Result<()> {
    locator.validate_minimal()?;
    ensure!(
        locator.account_id.principal_id.as_str() == crate::harness::actor_core_id(&holder.actor)?
            && &locator.account_id.station_id == station.service_id(),
        "locator did not bind the holder account"
    );
    ensure!(
        locator.expires_at == issue.expires_at
            && locator.locator_ref_digest.as_str()
                == format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(issue.locator_token.as_bytes()))
                ),
        "locator secret digest or expiry mismatch"
    );
    ensure!(
        matches!(&locator.service_resolution,arkret_models_identity::ServiceResolutionCarrier::ResolutionUrl {resolution_url} if resolution_url==&station.url(&arkret_models_identity::canonical_service_resolution_path(station.service_id()))),
        "locator changed its canonical service route"
    );
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: station
            .federation_signing_key()?
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let proof = locator
        .proofs
        .iter()
        .find(|p| p.proof_purpose == PrincipalLocatorProofPurpose::RecipientServiceAcceptance)
        .context("Station locator acceptance proof")?;
    proof.proof.validate_production()?;
    arkret_signatures::verify_ed25519_raw_transcript_signature(
        &locator.proof_signing_bytes(&proof.proof)?,
        proof
            .proof
            .signature
            .as_deref()
            .context("expected Station native signature")?,
        &key,
    )?;
    Ok(())
}

async fn command<T: Serialize>(holder: &TestActorClient, path: &str, body: &T) -> Result<Response> {
    let mut request = holder.post(path);
    if path == "/_arkret/self/invite-locators" {
        request = request.header("Idempotency-Key", uuid::Uuid::now_v7().to_string());
    }
    Ok(request.canonical_json(body)?.send().await?)
}

async fn manageable(holder: &TestActorClient) -> Result<Vec<InviteLocatorListEntry>> {
    let mut rows: Vec<InviteLocatorListEntry> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut get = holder
            .get("/_arkret/self/invite-locators")
            .query(&[("limit", 1)]);
        if let Some(key) = &cursor {
            get = get.query(&[("cursor", key)]);
        }
        // Closed SDK decode rejects extra fields, including tokens and their digests.
        let page: InviteLocatorListResponseBody = private_json(get.send().await?).await?;
        page.validate(1)?;
        for entry in page.locators {
            ensure!(
                rows.last()
                    .is_none_or(|last| (last.expires_at, last.locator_id.as_str())
                        < (entry.expires_at, entry.locator_id.as_str())),
                "locator continuation repeated its boundary"
            );
            rows.push(entry);
        }
        if !page.has_more {
            return Ok(rows);
        }
        ensure!(
            page.next_cursor != cursor,
            "locator cursor failed to advance"
        );
        cursor = page.next_cursor;
    }
}

pub(super) async fn exercise(station: &ArkretServer, holder: &TestActorClient) -> Result<()> {
    let issue_path = "/_arkret/self/invite-locators";
    let revoke_path = arkret_wire::ServiceOperationId::SelfInviteLocatorCommandRevokeV1
        .descriptor()
        .http_path;
    let hint = PrincipalLocatorDisplayHint {
        display_name_hint: Some("Cotest locator".into()),
        avatar_blob_ref: None,
    };
    let started = arkret_canonical::Timestamp::now();
    let issued: InviteLocatorIssueResponseBody = private_json(
        command(
            holder,
            issue_path,
            &InviteLocatorIssueRequestBody {
                replaces_locator_id: None,
                ttl_ms: Some(60_000),
                one_time_use: Some(false),
                display_hint: Some(Some(hint.clone())),
            },
        )
        .await?,
    )
    .await?;
    ensure!(
        manageable(holder)
            .await?
            .iter()
            .any(|row| row.locator_id == issued.locator_id
                && row.state == InviteLocatorListState::Active
                && row.display_hint.as_ref() == Some(&hint)),
        "missing active locator"
    );
    ensure!(
        issued.locator_token.len() == 32
            && arkret_canonical::base64url_decode(&issued.locator_token)?.len() == 24
            && serde_json::from_slice::<Value>(&arkret_canonical::base64url_decode(
                &issued.locator_token
            )?)
            .is_err(),
        "locator token is not an opaque 192-bit secret"
    );
    let ttl = (issued.expires_at - started).as_secs();
    ensure!(
        (55..=65).contains(&ttl),
        "locator expiry did not use requested TTL"
    );
    let query = station
        .http()
        .post(format!(
            "{}?locator_token={}",
            station.url("/_arkret/open/invite-locators/resolve"),
            issued.locator_token
        ))
        .json(&InviteLocatorResolveRequestBody::new(&issued.locator_token))
        .send()
        .await?;
    ensure!(
        query.status() == StatusCode::BAD_REQUEST,
        "locator token query leak was accepted"
    );
    let path = station
        .http()
        .post(station.url(&format!(
            "/_arkret/open/invite-locators/resolve/{}",
            issued.locator_token
        )))
        .json(&InviteLocatorResolveRequestBody::new(&issued.locator_token))
        .send()
        .await?;
    let path_status = path.status();
    let path_problem: Value = path.json().await?;
    ensure!(
        path_status == StatusCode::NOT_FOUND
            && path_problem["type"] == "https://arkret.org/problems/not_found",
        "locator token path leak was accepted"
    );
    let response = resolve(station, &issued.locator_token).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "issued locator not resolved"
    );
    let locator: PrincipalLocator = response.json().await?;
    verify(station, holder, &issued, &locator)?;
    ensure!(
        matches!(manageable(holder).await?.as_slice(), [entry]
            if entry.locator_id == issued.locator_id
            && entry.issued_at == locator.issued_at
            && entry.expires_at == issued.expires_at
            && !entry.single_use && entry.state == InviteLocatorListState::Active
            && entry.display_hint.as_ref() == Some(&hint)),
        "resolved reusable locator did not retain its active metadata"
    );
    ensure!(
        locator.display_hint == Some(hint.clone()),
        "issued display hint lost"
    );
    let rotated: InviteLocatorIssueResponseBody = private_json(
        command(
            holder,
            issue_path,
            &InviteLocatorIssueRequestBody {
                replaces_locator_id: Some(issued.locator_id.clone()),
                ttl_ms: None,
                one_time_use: None,
                display_hint: None,
            },
        )
        .await?,
    )
    .await?;
    ensure!(
        rotated.locator_token != issued.locator_token
            && !rotated.one_time_use
            && (rotated.expires_at - locator.issued_at).as_millis() >= 60_000,
        "rotation did not preserve TTL or replace the secret"
    );
    let unknown = arkret_canonical::base64url_encode([0x5b; 24]);
    let missing = fingerprint(resolve(station, &unknown).await?).await?;
    ensure!(
        missing.0 == StatusCode::NOT_FOUND
            && fingerprint(resolve(station, &issued.locator_token).await?).await? == missing,
        "rotated locator disclosed a different absence shape"
    );
    let next: PrincipalLocator = resolve(station, &rotated.locator_token)
        .await?
        .error_for_status()?
        .json()
        .await?;
    verify(station, holder, &rotated, &next)?;
    ensure!(
        matches!(manageable(holder).await?.as_slice(), [entry]
            if entry.locator_id == rotated.locator_id
            && entry.state == InviteLocatorListState::Active
            && entry.display_hint.as_ref() == Some(&hint)),
        "rotation did not replace the manageable locator"
    );
    ensure!(
        next.display_hint == Some(hint),
        "rotation lost retained display hint"
    );
    let revoke = InviteLocatorRevokeRequestBody {
        locator_id: rotated.locator_id.clone(),
    };
    let first: InviteLocatorRevokeResponseBody = command(holder, revoke_path, &revoke)
        .await?
        .error_for_status()?
        .json()
        .await?;
    let retry: InviteLocatorRevokeResponseBody = command(holder, revoke_path, &revoke)
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        first == retry
            && fingerprint(resolve(station, &rotated.locator_token).await?).await? == missing,
        "locator revoke was not idempotent or disclosed secret history"
    );
    ensure!(
        manageable(holder).await?.is_empty(),
        "revoked locator remained manageable"
    );
    for ttl in [59_000, 3_601_000] {
        let response = command(
            holder,
            issue_path,
            &InviteLocatorIssueRequestBody {
                replaces_locator_id: None,
                ttl_ms: Some(ttl),
                ..Default::default()
            },
        )
        .await?;
        ensure!(
            response.status() == StatusCode::BAD_REQUEST,
            "out-of-range locator TTL accepted"
        );
    }
    let fresh: InviteLocatorIssueResponseBody = private_json(
        command(
            holder,
            issue_path,
            &InviteLocatorIssueRequestBody {
                replaces_locator_id: None,
                ttl_ms: Some(120_000),
                display_hint: Some(Some(PrincipalLocatorDisplayHint {
                    display_name_hint: Some("Clear me".into()),
                    avatar_blob_ref: None,
                })),
                ..Default::default()
            },
        )
        .await?,
    )
    .await?;
    let one: InviteLocatorIssueResponseBody = private_json(
        command(
            holder,
            issue_path,
            &InviteLocatorIssueRequestBody {
                replaces_locator_id: Some(fresh.locator_id),
                ttl_ms: Some(60_000),
                one_time_use: Some(true),
                display_hint: Some(None),
            },
        )
        .await?,
    )
    .await?;
    ensure!(one.one_time_use, "rotation lost one-time semantics");
    ensure!(
        matches!(manageable(holder).await?.as_slice(), [entry]
            if entry.locator_id == one.locator_id && entry.single_use
            && entry.state == InviteLocatorListState::Active && entry.display_hint.is_none()),
        "fresh single-use locator was not active"
    );
    let (a, b) = tokio::try_join!(
        resolve(station, &one.locator_token),
        resolve(station, &one.locator_token)
    )?;
    let mut statuses = [a.status().as_u16(), b.status().as_u16()];
    statuses.sort();
    ensure!(
        statuses == [200, 404],
        "one-time locator did not atomically admit exactly one resolver"
    );
    let success = if a.status() == StatusCode::OK { a } else { b };
    let one_locator: PrincipalLocator = success.json().await?;
    verify(station, holder, &one, &one_locator)?;
    let entries = manageable(holder).await?;
    ensure!(
        entries
            .iter()
            .all(|row| row.locator_id != rotated.locator_id && row.locator_id != issued.locator_id),
        "revoked or replaced locator listed"
    );
    ensure!(
        entries.iter().any(|row| row.locator_id == one.locator_id
            && row.state == InviteLocatorListState::ConsumedRevocable),
        "unbound consumed locator missing"
    );
    ensure!(
        matches!(manageable(holder).await?.as_slice(), [entry]
            if entry.locator_id == one.locator_id && entry.single_use
            && entry.state == InviteLocatorListState::ConsumedRevocable),
        "consumed unbound locator must remain revocable"
    );
    ensure!(
        one_locator.display_hint.is_none(),
        "explicit null did not clear locator display hint"
    );
    Ok(())
}

async fn issue_one(
    station: &ArkretServer,
    holder: &TestActorClient,
) -> Result<(InviteLocatorIssueResponseBody, PrincipalLocator)> {
    let key = uuid::Uuid::now_v7().to_string();
    let issue = || -> Result<_> {
        Ok(holder
            .post("/_arkret/self/invite-locators")
            .header("Idempotency-Key", &key)
            .canonical_json(&InviteLocatorIssueRequestBody {
                one_time_use: Some(true),
                ..Default::default()
            })?)
    };
    let first: InviteLocatorIssueResponseBody = private_json(issue()?.send().await?).await?;
    let replay: InviteLocatorIssueResponseBody = private_json(issue()?.send().await?).await?;
    ensure!(
        first == replay && first.one_time_use,
        "issue retry changed the original one-time code"
    );
    let locator: PrincipalLocator = resolve(station, &first.locator_token)
        .await?
        .error_for_status()?
        .json()
        .await?;
    verify(station, holder, &first, &locator)?;
    Ok((first, locator))
}

async fn binding_count(
    station: &ArkretServer,
    issue: &InviteLocatorIssueResponseBody,
) -> Result<i64> {
    let url = station
        .owned_database_url()
        .context("recipient database")?
        .to_owned();
    let id = issue.locator_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<i64> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        Ok(db
            .query_one(
                "SELECT count(*) FROM invite_locator_bindings WHERE one_time_locator=$1",
                &[&id],
            )?
            .get(0))
    })
    .await?
}

/// Exercise the authenticated sender, its outbox, and the actual recipient CAS.
pub(super) async fn dispatch(
    station: &ArkretServer,
    inviter: &TestActorClient,
    holder: &TestActorClient,
) -> Result<()> {
    let (issued, original) = issue_one(station, holder).await?;
    let (other, replacement) = issue_one(station, holder).await?;
    let expected = manageable(holder).await?;
    ensure!(
        expected.len() == 2
            && expected.iter().all(|entry| entry.single_use
                && entry.state == InviteLocatorListState::ConsumedRevocable)
            && [&issued, &other].iter().all(|issue| expected
                .iter()
                .any(|entry| entry.locator_id == issue.locator_id)),
        "consumed locator inventory differs from the two unbound codes"
    );
    let client = holder.sdk();
    let first = client
        .list_invite_locators(&arkret_wire::cursor::PageQuery {
            cursor: None,
            limit: Some(1),
        })
        .await?;
    ensure!(
        first.has_more && first.locators == expected[..1],
        "invalid first locator page"
    );
    let cursor = first
        .next_cursor
        .as_ref()
        .context("missing locator continuation")?;
    let last = client
        .list_invite_locators(&arkret_wire::cursor::PageQuery {
            cursor: Some(cursor.clone()),
            limit: Some(1),
        })
        .await?;
    ensure!(
        !last.has_more && last.next_cursor.is_none() && last.locators == expected[1..],
        "locator continuation skipped or repeated a row"
    );
    let evidence = IntroductionEvidence::LocatorRef {
        principal_locator: original,
    };
    let prepared = crate::scenarios::invite_service_fanout_live::prepare_invite_with_evidence(
        inviter,
        holder,
        "one-time cross-station invite",
        evidence,
    )
    .await?;
    let send = |body: &SelfInviteDispatchRequestBody, key: &str| -> Result<_> {
        Ok(inviter
            .post("/_arkret/self/invites/dispatch")
            .header("Idempotency-Key", key)
            .canonical_json(body)?)
    };
    let mut swapped = prepared.request.clone();
    swapped.introduction_evidence = IntroductionEvidence::LocatorRef {
        principal_locator: replacement,
    };
    let mismatch = send(&swapped, "wrong-original")?.send().await?;
    ensure!(
        mismatch.status().is_client_error(),
        "dispatch accepted another code for the same account"
    );
    ensure!(
        binding_count(station, &other).await? == 0 && binding_count(station, &issued).await? == 0,
        "rejected dispatch consumed a delivery binding"
    );
    for key in ["initial", "initial", "different-transport-key"] {
        let outcome: InviteDeliveryResponseBody = send(&prepared.request, key)?
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            matches!(
                outcome.status,
                InviteDeliveryOutcomeStatus::Accepted | InviteDeliveryOutcomeStatus::Duplicate
            ) && outcome.disclosed_outcome.is_none(),
            "cross-station retry revealed a private result"
        );
    }
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while binding_count(station, &issued).await? == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("one-time delivery did not reach the holder")??;
    ensure!(
        binding_count(station, &issued).await? == 1 && binding_count(station, &other).await? == 0,
        "cross-station dispatch failed to bind the exact one-time code"
    );
    let entries = manageable(holder).await?;
    ensure!(
        entries
            .iter()
            .all(|entry| entry.locator_id != issued.locator_id)
            && entries
                .iter()
                .any(|entry| entry.locator_id == other.locator_id
                    && entry.state == InviteLocatorListState::ConsumedRevocable),
        "management page did not distinguish bound and unbound codes"
    );
    Ok(())
}
