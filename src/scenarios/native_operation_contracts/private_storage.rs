//! Actual encrypted backup custody and issued cursor revocation through native authorities.
mod challenge_once;

use anyhow::Result;
use arkret_crypto::backup::{
    KeyBackupAuthorizationBinding, build_key_backup_envelope, build_key_backup_successor_envelope,
    decrypt_key_backup_envelope, derive_vault_kek,
};
use arkret_models_crypto::*;
use arkret_wire::{ActorId, Base64UrlString, DidUrl, PayloadProof};
use ed25519_dalek::Signer as _;

use super::*;
use crate::harness::{CanonicalJsonBody as _, expect_json, expect_response};

const SCOPE: [&str; 6] = [
    "ak.gate.account.recovery_policy_approval.command.issue.v1",
    "ak.self.keys.backup.unlock_challenge.command.issue.v1",
    "ak.self.keys.backup.command.unlock.v1",
    "ak.self.keys.backup.delete_challenge.command.issue.v1",
    "ak.self.keys.backup.command.erase.v1",
    "ak.self.actor_private_events.command.submit.v1",
];

fn entropy() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).context("obtain private backup entropy")?;
    Ok(bytes)
}

fn encoded(bytes: &[u8]) -> Result<Base64UrlString> {
    Base64UrlString::new(arkret_canonical::base64url_encode(bytes)).map_err(anyhow::Error::msg)
}

async fn delete_footprint(
    database: &str,
    backup: &str,
    challenge: &str,
    replay_key: &str,
) -> Result<Value> {
    let (database, backup, challenge, replay_key) = (
        database.to_owned(),
        backup.to_owned(),
        challenge.to_owned(),
        replay_key.to_owned(),
    );
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let raw_id=backup.strip_prefix("ak:backup:").context("backup id prefix")?;
        let backup=db.query("SELECT payload FROM key_backups WHERE id::text=$1",&[&raw_id])?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
        let challenge:Value=db.query_one("SELECT to_jsonb(c) FROM key_backup_delete_challenges c WHERE challenge_token=$1",&[&challenge])?.get(0);
        let receipts=db.query("SELECT to_jsonb(r) FROM idempotency_keys r WHERE operation_id='ak.self.keys.backup.command.erase' AND idempotency_key=$1",&[&replay_key])?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
        Ok(json!({"backups":backup,"challenge":challenge,"receipts":receipts}))
    }).await?
}

async fn delete_empty(builder: reqwest::RequestBuilder) -> Result<u16> {
    let response = expect_response(builder, reqwest::StatusCode::NO_CONTENT).await?;
    ensure!(
        response.body.is_empty(),
        "registered backup delete returned an entity body"
    );
    Ok(response.status.as_u16())
}

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(async {
        let deployment = crate::harness::deployment::actual_agent_deployment("native-private-storage").await?;
        let mut fixture=crate::scenarios::_helpers::canonical_api::CanonicalApiFixture::from_owned(deployment.station,deployment.controller,deployment.http,deployment.endpoints,deployment.oidc_client_id);
        let client=&fixture.client;
        let private_route=super::actor_private::exercise(&mut fixture.server,client,&deployment.account).await?;
        let principal = client.principal.as_ref().context("accepted Device custody absent")?;
        let backup_id = arkret_identifiers::new_prefixed_uuid7("ak:backup:").parse()?;
        let passphrase = zeroize::Zeroizing::new(arkret_crypto::backup::format_backup_passphrase(&entropy()?));
        let secret = zeroize::Zeroizing::new(entropy()?);
        let secret_wire = encoded(secret.as_ref())?;
        let kek = derive_vault_kek(passphrase.as_bytes())?;
        let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id)).map_err(anyhow::Error::msg)?;
        let auth_binding = KeyBackupAuthorizationBinding {
            device_id: principal.device_id.clone(),
            verification_method: method.clone(),
            signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
            device_authorize_event_id: principal.founding_authorize_event_id.clone(),
        };
        let items = || {
            vec![SecretStorageSecret {
                item_kind: SecretStorageItemKind::MlsGroupSecretsBackupKey,
                secret_key: "mls_group_secrets_backup_key".into(),
                secret_base64url: secret_wire.clone(),
                secret_generation: None,
                extra: Default::default(),
            }]
        };
        let sign_device =
            |bytes: &[u8]| Ok(principal.device_signing_key.sign(bytes).to_bytes().to_vec());
        let envelope = build_key_backup_envelope(
            backup_id,
            ActorId::account(deployment.account.clone()),
            Some(principal.device_id.clone()),
            BackupKind::SecretStorage,
            "kb_1",
            "key_backup",
            &kek,
            items(),
            &auth_binding,
            &sign_device,
        )?;
        let seal_successor = |predecessor: &KeyBackup| -> Result<KeyBackup> {
            let next_id = arkret_identifiers::new_prefixed_uuid7("ak:backup:").parse()?;
            Ok(build_key_backup_successor_envelope(
                next_id,
                predecessor,
                Some(principal.device_id.clone()),
                "kb_1",
                &kek,
                items(),
                &auth_binding,
                &sign_device,
                None,
            )?)
        };
        let combo_envelope = seal_successor(&envelope)?;
        let trusted_envelope = seal_successor(&combo_envelope)?;
        let deletion_envelope = seal_successor(&trusted_envelope)?;
        envelope.validate()?;
        let base = format!("/_arkret/self/keys/backups/{}", envelope.backup_id);
        let stored = expect_json(client.put(&base).header("Idempotency-Key", arkret_identifiers::new_prefixed_uuid7("ak:request:")).json(&envelope.upload_for_path(&envelope.backup_id)?), reqwest::StatusCode::OK).await?;
        ensure!(stored["status"]=="accepted", "real encrypted envelope was not accepted");
        for successor in [&combo_envelope, &trusted_envelope, &deletion_envelope] {
            let successor_base = format!("/_arkret/self/keys/backups/{}", successor.backup_id);
            let successor_stored = expect_json(
                client
                    .put(&successor_base)
                    .header("Idempotency-Key", arkret_identifiers::new_prefixed_uuid7("ak:request:"))
                    .json(&successor.upload_for_path(&successor.backup_id)?),
                reqwest::StatusCode::OK,
            )
            .await?;
            ensure!(
                successor_stored["status"] == "accepted",
                "active-series successor envelope was not accepted"
            );
        }
        let deletion_base=format!("/_arkret/self/keys/backups/{}",deletion_envelope.backup_id);
        let listing=client.sdk().list_key_backups(&KeyBackupsListQuery {
 series_id:None,backup_kind:None,cursor:None,limit:None }).await?;
        let author=crate::scenarios::device_revoke_live::DeviceAuthor::from_client(client)?;
        let pointer=author.pointer(&envelope.series_id,1,Vec::new(),None,&listing.active_series.authority_commit_id)?;
        crate::scenarios::human_device_producer_live::submit_and_expect_commit(client,&deployment.account,principal.device_id.as_str(),&pointer).await?;
        let accepted_pointer=crate::scenarios::mls_lifecycle_live::accepted_full_view(client,&pointer.event_id).await?;
        let challenge_request = KeysBackupsIssueUnlockChallengeRequestBody {
    content_history: None,
 request_id: arkret_wire::RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64) };
        let challenge: KeysBackupsUnlockChallenge = serde_json::from_value(expect_json(client.post(&format!("{base}/unlock-challenges")).json(&challenge_request), reqwest::StatusCode::OK).await?)?;
        challenge.validate_at(arkret_canonical::Timestamp::now())?;
        ensure!(challenge.account_id==deployment.account && challenge.backup_id==envelope.backup_id && challenge.requesting_device_id==principal.device_id && challenge.ciphertext_digest==envelope.ciphertext_digest, "unlock challenge changed its accepted target");
        let mut proof = AccountKeyBackupUnlockProof {
    content_history: None,
 schema:AccountKeyBackupUnlockProof::SCHEMA.into(), authority:KeyBackupUnlockAuthority::CurrentDevice { challenge_token:challenge.challenge_token.clone() },
            account_id:challenge.account_id.clone(),requesting_device_id:challenge.requesting_device_id.clone(),backup_id:challenge.backup_id.clone(),backup_kind:envelope.backup_kind,series_id:challenge.series_id.clone(),ciphertext_digest:challenge.ciphertext_digest.clone(),challenge:challenge.challenge.clone(),service_id:challenge.service_id.clone(),audience:challenge.audience.clone(),issued_at:challenge.issued_at,expires_at:challenge.expires_at,
            signature_proof:KeyBackupUnlockSignatureProof { verification_method:method.clone(),signature_algorithm:KeyBackupSignatureAlgorithm::Ed25519,signature:encoded(&[0u8;64])? } };
        proof.signature_proof.signature=encoded(&principal.device_signing_key.sign(&proof.signing_payload_bytes()?).to_bytes())?;
        proof.validate_for_challenge(&challenge)?;
        let request=KeysBackupsUnlockRequestBody::account(proof);
        let unlocked:KeyBackup=serde_json::from_value(expect_json(client.post(&format!("{base}/unlock")).json(&request),reqwest::StatusCode::OK).await?)?;
        ensure!(serde_json::to_value(&unlocked)?==serde_json::to_value(&envelope)?, "unlock changed the accepted encrypted envelope");
        let plaintext=decrypt_key_backup_envelope(&principal.device_signing_key.verifying_key(),passphrase.as_bytes(), &unlocked)?;
        ensure!(plaintext.items.len()==1 && matches!(&plaintext.items[0], arkret_models_crypto::SecretStorageEntry::Secret(item) if item.secret_base64url == encoded(secret.as_ref())?), "real backup could not restore its retained secret");
        let database=fixture.server.owned_database_url().context("failure injection requires the scenario-owned isolated database")?.to_owned();
        let before_database=database.clone();
        let id=envelope.backup_id.to_string();
        let deletion_id=deletion_envelope.backup_id.to_string();
        let before=tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut db=postgres::Client::connect(&before_database,postgres::NoTls)?;
            let raw_id=id.strip_prefix("ak:backup:").context("backup id prefix")?;
            let backup:Value=db.query_one("SELECT to_jsonb(b) FROM key_backups b WHERE id::text=$1",&[&raw_id])?.get(0);
            let raw_delete=deletion_id.strip_prefix("ak:backup:").context("deletion backup id prefix")?;
            let delete_backup:Value=db.query_one("SELECT to_jsonb(b) FROM key_backups b WHERE id::text=$1",&[&raw_delete])?.get(0);
            let authorities=db.query("SELECT to_jsonb(a) FROM key_backup_unlock_authorities a",&[])?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
            let entries=db.query("SELECT to_jsonb(e) FROM key_backup_unlock_entries e WHERE backup_id=$1",&[&id])?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
            Ok(json!({"backup":backup,"delete_backup":delete_backup,"unlock_authorities":authorities,"unlock_entries":entries}))
        }).await??;
        ensure!(before["backup"]["payload"]==serde_json::to_value(&envelope)?, "durable backup differs from its accepted original");
        ensure!(before["delete_backup"]["payload"]==serde_json::to_value(&deletion_envelope)?,"deletion target differs from its durable original");
        let trusted_method=accepted_pointer.commit.signature.verification_method.clone();
        let trusted_service=TrustedRecoveryServiceEntry { service_id:fixture.server.service_id().clone(),audience:fixture.server.base_url().origin().ascii_serialization(),authorization_verification_method:trusted_method.clone() };
        let recovery_authority=crate::scenarios::human_pcr_station_binding::recovery::prepare_recovery_authority_with_trusted_service(client,Some(trusted_service)).await?;
        let policy=crate::scenarios::mls_lifecycle_live::accepted_full_view(client,&recovery_authority.policy_event.event_id).await?;
        let (candidate,_gate,initial,_handoff,grant_ref)=fixture.recovery_candidate().await?;
        let candidate_author=crate::scenarios::device_revoke_live::DeviceAuthor::from_client(&candidate)?;
        let recovery_session=crate::scenarios::device_revoke_live::create_verified_recovery_unlock_session_bound(&candidate,&candidate_author,&recovery_authority.method,recovery_authority.seed,
            candidate.principal.as_ref().context("candidate custody absent")?.device_signing_key.to_bytes(),(grant_ref,Base64UrlString::new(initial.session_public_key.thumbprint_sha256()?).map_err(anyhow::Error::msg)?),crate::scenarios::_helpers::coauth_bootstrap::JOINT_TRUST_DOMAIN.parse()?).await?;
        let delete_challenge:KeysBackupsDeleteChallenge=serde_json::from_value(expect_json(client.post(&format!("{deletion_base}/delete-challenges")).json(&KeysBackupsIssueDeleteChallengeRequestBody { request_id: arkret_wire::RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64) }),reqwest::StatusCode::OK).await?)?;
        let delete_transcript = delete_challenge.delete_intent_transcript_for_recovery_unlock(None);
        let (delete_digest, delete_binding) = delete_challenge.delete_proof_binding_bytes(
            &delete_transcript,
            &recovery_authority.method,
            delete_challenge.issued_at,
        )?;
        let recovery_signer = ed25519_dalek::SigningKey::from_bytes(&recovery_authority.seed);
        let delete_request = KeysBackupsEraseRequestBody::Package { backup_id:deletion_envelope.backup_id.clone(),
            request_id: delete_challenge.request_id.clone(),
            challenge_token: delete_challenge.challenge_token.clone(),
            proof: HighRiskAuthorityProof::RecoveryUnlock(HighRiskRecoveryUnlockProofBody {
                kind: RecoveryUnlockProofKind::RecoveryUnlock,
                proof: PayloadProof {
                    verification_method: recovery_authority.method.clone(),
                    payload_digest: Some(delete_digest),
                    created_at: delete_challenge.issued_at,
                    domain: None,
                    audience: None,
                    proof_purpose: None,
                    signature: Some(arkret_canonical::base64url_encode(
                        recovery_signer.sign(&delete_binding).to_bytes(),
                    )),
                },
            }),
            reason: None,
        };
        let erase_operation = arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1;
        let replay_key=format!("{}:{}:{}",erase_operation,deletion_envelope.backup_id,delete_challenge.request_id);
        let rollback_before=delete_footprint(&database,deletion_envelope.backup_id.as_str(),delete_challenge.challenge_token.as_str(),&replay_key).await?;
        let fault_database=database.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db=postgres::Client::connect(&fault_database,postgres::NoTls)?;
            db.batch_execute("CREATE FUNCTION cotest_reject_delete_receipt() RETURNS trigger LANGUAGE plpgsql AS $function$ BEGIN IF NEW.operation_id='ak.self.keys.backup.command.erase' THEN RAISE EXCEPTION 'native delete receipt failure injection'; END IF; RETURN NEW; END $function$; CREATE TRIGGER cotest_reject_delete_receipt BEFORE INSERT ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION cotest_reject_delete_receipt();")?;
            Ok(())
        }).await??;
        let refused=client.post("/_arkret/self/keys/backups/erase").canonical_json(&delete_request)?.send().await?;
        let refused_status=refused.status();
        let refused_body:Value=refused.json().await?;
        let rollback_after=delete_footprint(&database,deletion_envelope.backup_id.as_str(),delete_challenge.challenge_token.as_str(),&replay_key).await?;
        let fault_database=database.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            postgres::Client::connect(&fault_database,postgres::NoTls)?.batch_execute("DROP TRIGGER cotest_reject_delete_receipt ON idempotency_keys; DROP FUNCTION cotest_reject_delete_receipt();")?;
            Ok(())
        }).await??;
        retain_diagnostic("delete-rollback",&json!({"status":refused_status.as_u16(),"response":refused_body,"before":rollback_before,"after":rollback_after}))?;
        ensure!(refused_status==reqwest::StatusCode::INTERNAL_SERVER_ERROR && rollback_before==rollback_after,"receipt write failure did not roll back deletion and challenge consumption");
        let deleted=delete_empty(client.post("/_arkret/self/keys/backups/erase").json(&delete_request)).await?;
        let delete_replay=delete_empty(client.post("/_arkret/self/keys/backups/erase").json(&delete_request)).await?;
        ensure!(deleted==204 && deleted==delete_replay,"delete exact replay lost the atomically accepted outcome");
        client.sdk().erase_key_backup(&delete_request).await?;
        let accepted_delete=delete_footprint(&database,deletion_envelope.backup_id.as_str(),delete_challenge.challenge_token.as_str(),&replay_key).await?;
        ensure!(accepted_delete["receipts"].as_array().is_some_and(|rows|rows.len()==1 && rows[0]["response_body"].is_null() && rows[0]["response_status"]==deleted),"delete response differs from its durable receipt");
        let trusted_base=format!("/_arkret/self/keys/backups/{}",trusted_envelope.backup_id);
        let trusted_challenge:KeysBackupsDeleteChallenge=serde_json::from_value(expect_json(client.post(&format!("{trusted_base}/delete-challenges")).json(&KeysBackupsIssueDeleteChallengeRequestBody { request_id: arkret_wire::RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64) }),reqwest::StatusCode::OK).await?)?;
        let trusted_transcript = trusted_challenge.delete_intent_transcript_for_trusted_recovery_service(
            None,
            fixture.server.service_id(),
        );
        let (initiating_digest, initiating_binding) = trusted_challenge.delete_proof_binding_bytes(
            &trusted_transcript,
            &method,
            trusted_challenge.issued_at,
        )?;
        let initiating_device_proof = PayloadProof {
            verification_method: method.clone(),
            payload_digest: Some(initiating_digest),
            created_at: trusted_challenge.issued_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(arkret_canonical::base64url_encode(
                principal.device_signing_key.sign(&initiating_binding).to_bytes(),
            )),
        };
        let (trusted_digest, trusted_binding) = trusted_challenge.delete_proof_binding_bytes(
            &trusted_transcript,
            &trusted_method,
            trusted_challenge.issued_at,
        )?;
        let recovery_service_proof = PayloadProof {
            verification_method: trusted_method,
            payload_digest: Some(trusted_digest),
            created_at: trusted_challenge.issued_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(arkret_canonical::base64url_encode(
                fixture
                    .server
                    .federation_signing_key()?
                    .sign(&trusted_binding)
                    .to_bytes(),
            )),
        };
        let trusted_request = KeysBackupsEraseRequestBody::Package { backup_id:trusted_envelope.backup_id.clone(),
            request_id: trusted_challenge.request_id.clone(),
            challenge_token: trusted_challenge.challenge_token.clone(),
            proof: HighRiskAuthorityProof::TrustedRecoveryService(
                HighRiskTrustedRecoveryServiceProofBody {
                    kind: TrustedRecoveryServiceProofKind::TrustedRecoveryService,
                    recovery_service_id: fixture.server.service_id().clone(),
                    initiating_device_proof,
                    recovery_service_proof,
                },
            ),
            reason: None,
        };
        let mut wrong_service = trusted_request.clone();
        if let KeysBackupsEraseRequestBody::Package{proof: HighRiskAuthorityProof::TrustedRecoveryService(body),..}=&mut wrong_service {
            body.recovery_service_id = deployment.account.principal_id.clone();
        }
        let wrong = client
            .post("/_arkret/self/keys/backups/erase")
            .canonical_json(&wrong_service)?
            .send()
            .await?;
        ensure!(
            wrong.status().is_client_error(),
            "an undelegated service obtained delete authority"
        );
        let trusted_deleted =
            delete_empty(client.post("/_arkret/self/keys/backups/erase").json(&trusted_request))
                .await?;
        ensure!(
            trusted_deleted == 204
                && delete_empty(
                    client
                        .post("/_arkret/self/keys/backups/erase")
                        .json(&trusted_request)
                )
                .await?
                    == trusted_deleted,
            "trusted-service delete did not preserve its accepted original"
        );
        let trusted_key=format!("{}:{}:{}",erase_operation,trusted_envelope.backup_id,trusted_challenge.request_id);
        let trusted_original=delete_footprint(&database,trusted_envelope.backup_id.as_str(),trusted_challenge.challenge_token.as_str(),&trusted_key).await?;
        ensure!(accepted_delete["backups"].as_array().is_some_and(Vec::is_empty), "native delete did not remove the accepted envelope");
        let id=deletion_envelope.backup_id.to_string();
        let challenge_token=delete_challenge.challenge_token.to_string();
        let after=tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
            let raw_id=id.strip_prefix("ak:backup:").context("backup id prefix")?;
            let remaining:i64=db.query_one("SELECT count(*) FROM key_backups WHERE id::text=$1",&[&raw_id])?.get(0);
            let challenge:Value=db.query_one("SELECT to_jsonb(c) FROM key_backup_delete_challenges c WHERE challenge_token=$1",&[&challenge_token])?.get(0);
            Ok(json!({"backup_count":remaining,"delete_challenge":challenge}))
        }).await??;
        ensure!(after["backup_count"]==0 && after["delete_challenge"]["consumed_at"].is_string(), "native delete side effect is missing");
        let combo_delete_signer=ed25519_dalek::SigningKey::from_bytes(&recovery_authority.seed);
        let challenge_once=crate::harness::heap_future(|| challenge_once::run(
            &mut fixture.server,client,&envelope,&combo_envelope,&delete_request,
            &combo_delete_signer,
        )).await?;
        Ok::<_,anyhow::Error>(json!({"private_route":private_route,"envelope":envelope,"deletion_envelope":deletion_envelope,"accepted_pointer":accepted_pointer,"recovery_policy":policy,"recovery_session":recovery_session,"unlocked":unlocked,"unlock_challenge":challenge,"delete_challenge":delete_challenge,"delete_request":delete_request,"deleted":deleted,"trusted_envelope":trusted_envelope,"trusted_request":trusted_request,"trusted_deleted":trusted_deleted,"trusted_original":trusted_original,"delete_replay":delete_replay,"sdk_delete_replay_verified":true,"accepted_delete":accepted_delete,"rollback_probe":{"status":refused_status.as_u16(),"response":refused_body,"before":rollback_before,"after":rollback_after},"before":before,"after":after,"challenge_once":challenge_once,"processes":[deployment.coauth.server.native_process_identity()?,fixture.server.native_process_identity()?]}))
    }).await;
    retain_attempt("account-private-storage", &observations)?;
    let mut artifact = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    super::actor_private::verify(&observations, &artifact["private_route"])?;
    verify_native_pcr_commits(
        &observations,
        &[
            serde_json::from_value(artifact["accepted_pointer"].clone())?,
            serde_json::from_value(artifact["recovery_policy"].clone())?,
        ],
    )?;
    artifact["case"] = json!("account_private_storage");

    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("account-private-storage.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
