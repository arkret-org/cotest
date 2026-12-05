//! An issued replacement runtime discovers its original native recovery cut.
use arkret_models_crypto::{
    ContentRecoveryInventory, ContentRecoveryPreparation, ContentRecoveryPreparationState,
};

use super::*;

mod checkpoint;

pub async fn run_agent_recovery_preparation() -> Result<()> {
    let deployment =
        coauth_session_evidence::actual_agent_deployment("agent-recovery-preparation").await?;
    crate::harness::heap_future(move || exercise(deployment, None, false)).await
}

pub async fn run_agent_recovery_roster() -> Result<()> {
    remote_roster(false).await
}

pub async fn run_current_endpoint_recovery_roster() -> Result<()> {
    remote_roster(true).await
}

async fn remote_roster(current_endpoints_only: bool) -> Result<()> {
    let (home, governor) = cross_station_agent_join::independent_stations(None).await?;
    let realm = recovery_roster::Realm::create(&home, governor).await?;
    crate::harness::heap_future(move || exercise(home, Some(realm), current_endpoints_only)).await
}

async fn exercise(
    deployment: ActualAgentDeployment,
    remote: Option<recovery_roster::Realm>,
    current_endpoints_only: bool,
) -> Result<()> {
    let station = &deployment.station;
    crate::harness::heap_future(|| {
        crate::scenarios::human_pcr_station_binding::recovery::registered_word_policy(
            &deployment.controller,
            deployment.controller_recovery_words.clone(),
        )
    })
    .await
    .context("publish the policy bound to the controller's original registration words")?;
    let issuer = AgentSessionIssuer::Coauth {
        base: deployment.coauth.base_url(),
        database_url: &deployment.coauth.pg.connect_url,
    };
    let private_operations = [
        ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
        ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
        ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1,
        ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
        ServiceOperationId::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1,
    ];
    let mut ops = private_operations.to_vec();
    if remote.is_some() {
        ops.extend(recovery_roster::operations());
    } else {
        ops.push(ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1);
    }
    let complete = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(ops)?;
    let ops = complete.iter().map(String::as_str).collect::<Vec<_>>();
    let mut approved = requested_scope(&ops)?;
    if let Some(remote) = &remote {
        approved.resources.push(serde_json::from_value(
            json!({"kind":"realm","realm_id":remote.realm}),
        )?);
    }
    let mut initial = None;
    let paired = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_with_bootstrap(
            station,
            &issuer,
            (&deployment.controller, &deployment.account),
            "recover-agent",
            approved.clone(),
            None,
            Some(&mut initial),
        )
    })
    .await
    .context("provision original Agent, create its PCR and back up its first root")?;
    let mut first =
        crate::harness::heap_future(|| AgentRuntimeSession::issue_paired(station, issuer, paired))
            .await?;
    let initial = initial.context("first Agent root was not established")?;
    let remote = match remote {
        Some(remote) => {
            Some(crate::harness::heap_future(|| remote.join(&deployment, &mut first, &ops)).await?)
        }
        None => None,
    };
    let path = |id: &EventId| format!("/_arkret/self/mls/content-recoveries/{id}");
    if !current_endpoints_only {
        ensure!(
            first
                .runtime
                .get(&path(&first.key_authorization))
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND,
            "initial pairing exposed a recovery episode"
        );
    }
    let material = pairing_expiry_evidence::replacement_material_with_scope(
        station,
        &deployment.controller,
        &deployment.account,
        &first,
        30000,
        Some(approved),
    )
    .await?;
    let event = &material.body.authorize_event.event;
    let response: AgentKeyPairResponseBody = serde_json::from_value(
        expect_json(
            deployment
                .controller
                .authorize(station.http().post(format!(
                    "{}/_arkret/gate/account/agent-key-pair",
                    deployment.coauth.base_url()
                )))
                .header("Idempotency-Key", event.event_id.as_str())
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&material.body)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(response.authorize_event_ref == event.event_id);
    wait_for_activation(
        station,
        &material.bootstrap,
        &material.bootstrap.pairing_code,
        &first.agent_account.principal_id,
        &response.authorize_event_ref,
    )
    .await?;
    let payload = AgentKeyAuthorizePayload::try_from(event)?;
    coauth_session_evidence::wait_for_issuer_authorization(
        &deployment.coauth.pg.connect_url,
        &response.authorize_event_ref,
    )
    .await
    .context("issuer observed the replacement authorization through the native handoff")?;
    let fragment = payload
        .verification_method
        .as_str()
        .split_once('#')
        .context("runtime key fragment")?
        .1;
    let issue = async |operations: &[&str], realm_ids: Vec<arkret_wire::RealmId>| {
        let (grant, request) = coauth_session_evidence::issue_runtime_session_outcome(
            station,
            deployment.coauth.base_url(),
            &deployment.coauth.pg.connect_url,
            &first.agent_account.principal_id,
            &response.authorize_event_ref,
            &payload.verification_method,
            &material.key,
            operations,
            arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope {
                realm_ids,
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
        )
        .await?;
        station
            .client_with_issued_agent_session(
                first.agent_did.as_str(),
                fragment,
                material.key.clone(),
                deployment.coauth.base_url(),
                request,
                grant,
            )
            .await
    };
    // H verifies the private episode against this replacement's exact PCR
    // authorization. G independently authorizes access to the collaboration Realm.
    let (replacement, group_reader) = if let Some(group) = &remote {
        let mut private: std::collections::BTreeSet<&str> = if current_endpoints_only {
            [
                ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
                ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
            ]
            .into_iter()
            .collect()
        } else {
            private_operations.into_iter().collect()
        };
        // Every session of this endpoint retains the mandatory operations
        // selected by its original provision, including for PCR-only work.
        for capability in
            arkret_schema::agent_runtime_scope::selected_agent_runtime_capabilities(&complete)?
        {
            private.extend(
                arkret_schema::agent_runtime_capability_descriptor(capability)
                    .mandatory_operations
                    .iter()
                    .map(|operation| operation.as_str()),
            );
        }
        let own_operations = private.into_iter().collect::<Vec<_>>();
        let own = issue(&own_operations, Vec::new())
            .await
            .context("issue replacement session for its own recovery episode")?;
        let project = issue(&ops, vec![group.realm.realm.clone()])
            .await
            .context("issue replacement session for the joined project Realm")?;
        (own, project)
    } else {
        let own = issue(&ops, Vec::new()).await?;
        (own.clone(), own)
    };
    let url = path(&event.event_id);
    let database = station
        .owned_database_url()
        .context("Agent recovery station database")?
        .to_owned();
    let native_auth = event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one("SELECT (SELECT activation_state FROM agent_pairing_receipts WHERE authorize_event_ref=$1), (SELECT state FROM content_recovery_episodes WHERE authorization_event_ref=$1), (SELECT count(*) FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1)", &[&native_auth])?;
        let receipt: Option<String> = row.get(0);
        let episode: Option<String> = row.get(1);
        let inventories: i64 = row.get(2);
        eprintln!("replacement source: pairing={receipt:?} episode={episode:?} inventories={inventories}");
        ensure!(receipt.as_deref() == Some("active") && episode.is_some(), "the accepted replacement has no native recovery episode");
        Ok(())
    }).await??;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let observed = loop {
        let result: ContentRecoveryPreparation = serde_json::from_value(
            expect_json(replacement.get(&url), StatusCode::OK)
                .await
                .context("issued replacement runtime reads its own native recovery cut")?,
        )?;
        ensure!(
            result.pcr_cut.event_id == event.event_id
                && result.replacement.actor_id == ActorId::account(first.agent_account.clone())
                && result.replacement.signature_key_base64url
                    == arkret_canonical::base64url_encode(material.key.verifying_key().to_bytes())
                && result.replacement.endpoint
                    == (arkret_wire::MlsWelcomeRecipientEndpoint::AgentRuntime {
                        verification_method: payload.verification_method.clone()
                    })
        );
        if result.state == ContentRecoveryPreparationState::Prepared {
            break result;
        }
        ensure!(
            result.inventory_blob_ref.is_none() && std::time::Instant::now() < deadline,
            "native Agent preparation remained pending"
        );
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    };
    let reference = observed
        .inventory_blob_ref
        .as_ref()
        .context("missing prepared reference")?;
    let read = || {
        replacement
            .get("/_arkret/self/blob/get")
            .query(&[("blob_ref", reference.as_str())])
    };
    let bytes = read().send().await?.error_for_status()?.bytes().await?;
    ensure!(
        reference.as_str() == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&bytes)),
        "replacement runtime received bytes outside its prepared inventory"
    );
    if current_endpoints_only {
        let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
        ensure!(
            inventory.actor_id == observed.replacement.actor_id
                && inventory.replacement == observed.replacement
                && inventory.pcr_cut == observed.pcr_cut
                && inventory.authorization_event_ref == event.event_id
                && arkret_canonical::canonical_json_bytes(&inventory)? == bytes
        );
        let custodian: ContentRecoveryPreparation = serde_json::from_value(
            expect_json(deployment.controller.get(&url), StatusCode::OK).await?,
        )?;
        ensure!(custodian == observed);
        let successor = AgentRuntimeSession {
            verification_method: payload.verification_method,
            key_authorization: event.event_id.clone(),
            runtime: group_reader,
            runtime_key: material.key,
            issuer_request: None,
            ..first
        };
        eprintln!("authorized_roster_stage=replacement_inventory");
        let remote = remote.context("the current endpoint roster requires a remote Realm")?;
        return crate::harness::heap_future(|| remote.recover(&successor, &inventory, false, &[]))
            .await;
    }
    for response in [
        first.runtime.get(&url).send().await?,
        first
            .runtime
            .get("/_arkret/self/blob/get")
            .query(&[("blob_ref", reference.as_str())])
            .send()
            .await?,
    ] {
        ensure!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "superseded runtime could access the replacement inventory"
        );
    }
    let outsider = coauth_session_evidence::additional_controller(
        &deployment,
        "separate-history-reader",
        &format!("ak:device:{}", unique_uuid7()),
    )
    .await?;
    ensure!(
        outsider.get(&url).send().await?.status() == StatusCode::NOT_FOUND
            && outsider
                .get("/_arkret/self/blob/get")
                .query(&[("blob_ref", reference.as_str())])
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND,
        "a different holder could distinguish the private Agent preparation"
    );
    eprintln!(
        "prepared inventory: replacement read the addressed bytes, superseded runtime and unrelated account denied on both resources"
    );
    let custodian_preparation: ContentRecoveryPreparation = serde_json::from_value(
        expect_json(deployment.controller.get(&url), StatusCode::OK)
            .await
            .context("current Human custodian reads the Agent recovery cut")?,
    )?;
    ensure!(
        custodian_preparation == observed
            && deployment
                .controller
                .get("/_arkret/self/blob/get")
                .query(&[("blob_ref", reference.as_str())])
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?
                == bytes,
        "explicit original custodian did not read exactly this Agent's inventory"
    );
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    let scan = arkret_wire::StreamScanRequestBody {
        realm_id: first.agent_pcr.clone(),
        stream_ref: observed.pcr_cut.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 64,
    };
    let sdk = deployment.controller.sdk();
    let originals = sdk
        .scan_commit_stream(&scan)
        .await
        .context("current custodian scanning the registered Agent PCR")?;
    originals.validate_for_request(&scan)?;
    let accepted = sdk
        .committed_event_get(&event.event_id)
        .await
        .context("current custodian reading the replacement authorization original")?;
    let arkret_wire::CommittedEventView::Full(ref full) = accepted else {
        anyhow::bail!("custodian Agent original withheld")
    };
    ensure!(
        full.event == *event
            && full.commit.commit_id == observed.pcr_cut.commit_id
            && originals.committed_events.contains(&accepted),
        "custodian did not retain the original signed Agent authorization"
    );
    let controller_key = deployment
        .controller
        .principal
        .as_ref()
        .context("controller signer")?
        .device_signing_key
        .verifying_key();
    let plain = crate::harness::heap_future(|| {
        super::content_sidecar_evidence::recover_on_new_device(
            &deployment.controller,
            &initial.profile,
            &deployment.controller_recovery_words,
            initial.producer.clone(),
            None,
            Some((&initial.packet.actor_id, &first.custody_authorization)),
            &controller_key,
        )
    })
    .await
    .context("controller opens the original Agent Profile from its own signed custody grant")?;
    ensure!(
        plain.len() == 1
            && plain[0] == super::pcr_backup::PRIVATE_FIELDS
            && originals.committed_events.contains(&initial.profile)
    );
    let genesis = initial
        .packet
        .contents
        .iter()
        .find_map(|item| item.root_context.as_ref())
        .context("original Agent root has no Genesis reference")?;
    let arkret_wire::CommittedEventView::Full(genesis) =
        sdk.committed_event_get(&genesis.genesis_event_ref).await?
    else {
        anyhow::bail!("Agent MLS Genesis was withheld from its custodian")
    };
    let public = arkret_event_draft::pcr_public_blob_dependencies(&genesis.event)?;
    ensure!(
        public.len() == 2,
        "Agent Genesis did not bind both public MLS originals"
    );
    for blob in public {
        let data = sdk.blob_download(&blob, None).await?;
        ensure!(blob.as_str() == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&data)));
        ensure!(
            outsider
                .get("/_arkret/self/blob/get")
                .query(&[("blob_ref", blob.as_str())])
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND,
            "unrelated account could read Agent MLS material"
        );
    }
    let metadata = sdk
        .list_key_backups(&arkret_models_crypto::KeyBackupsListQuery {
            agent_id: Some(first.agent_account.principal_id.clone()),
            ..Default::default()
        })
        .await?;
    ensure!(
        metadata.active_series.account_id == first.agent_account
            && metadata.active_series.control_realm_id == first.agent_pcr
            && metadata
                .backups
                .iter()
                .any(|b| b.backup_id == initial.packet.backup_id
                    && b.ciphertext_digest == initial.packet.ciphertext_digest)
            && metadata
                .backups
                .iter()
                .all(|b| b.actor_id == initial.packet.actor_id),
        "custodian list did not select only the Agent root series"
    );
    for selector in [None, Some(first.agent_account.principal_id.as_str())] {
        let mut request = replacement.get("/_arkret/self/keys/backups");
        if let Some(id) = selector {
            request = request.query(&[("agent_id", id)]);
        }
        let own: arkret_models_crypto::KeysBackupsPage =
            serde_json::from_value(expect_json(request, StatusCode::OK).await?)?;
        ensure!(own.active_series == metadata.active_series && own.backups == metadata.backups);
    }
    ensure!(
        replacement
            .get("/_arkret/self/keys/backups")
            .query(&[("agent_id", deployment.account.principal_id.as_str())])
            .send()
            .await?
            .status()
            == StatusCode::NOT_FOUND,
        "runtime could select its controller's backup catalog"
    );
    ensure!(
        outsider
            .get(&format!(
                "/_arkret/self/committed-events/{}",
                event.event_id
            ))
            .send()
            .await?
            .status()
            == StatusCode::NOT_FOUND
            && outsider
                .get("/_arkret/self/keys/backups")
                .query(&[("agent_id", first.agent_account.principal_id.as_str())])
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND,
        "a different controller could distinguish an Agent original or its backup catalog"
    );
    ensure!(
        inventory.actor_id == observed.replacement.actor_id
            && inventory.replacement == observed.replacement
            && inventory.pcr_cut == observed.pcr_cut
            && inventory.authorization_event_ref == event.event_id
            && arkret_canonical::canonical_json_bytes(&inventory)? == bytes
            && reference.as_str()
                == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&bytes))
    );
    ensure!(
        observed
            == serde_json::from_value::<ContentRecoveryPreparation>(
                expect_json(replacement.get(&url), StatusCode::OK).await?
            )?
            && bytes == read().send().await?.error_for_status()?.bytes().await?
    );
    ensure!(
        replacement
            .get(&path(&first.key_authorization))
            .send()
            .await?
            .status()
            == StatusCode::NOT_FOUND
    );
    let db = station
        .owned_database_url()
        .context("Station database")?
        .to_owned();
    let id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || ->Result<()>{
        let mut conn=postgres::Client::connect(&db,postgres::NoTls)?;
        let count:i64=conn.query_one("SELECT count(*) FROM content_recovery_episodes e JOIN content_recovery_inventory_blobs b USING (authorization_event_ref) JOIN agent_pairing_receipts r ON r.authorize_event_ref=e.agent_pairing_ref WHERE e.authorization_event_ref=$1 AND r.activation_state='active' AND e.transaction_id IS NULL",&[&id])?.get(0);
        ensure!(count==1,"Agent pairing did not yield exactly one native inventory");
        Ok(())
    }).await??;
    let successor = AgentRuntimeSession {
        verification_method: payload.verification_method,
        key_authorization: event.event_id.clone(),
        runtime: group_reader,
        runtime_key: material.key,
        issuer_request: None,
        ..first
    };
    if let Some(remote) = remote {
        let denied_readers = [&first.runtime, &outsider];
        crate::harness::heap_future(|| {
            remote.recover(&successor, &inventory, true, &denied_readers)
        })
        .await?;
    } else {
        let head = checkpoint::coverage_head(&deployment.controller, &inventory).await?;
        let pending = crate::harness::heap_future(|| {
            checkpoint::pending(&successor, &inventory, reference, head)
        })
        .await?;
        let database = station
            .owned_database_url()
            .context("Agent recovery database")?;
        crate::harness::heap_future(|| {
            checkpoint::rejected_progress(&deployment.controller, &successor, pending, database)
        })
        .await?;
    }
    eprintln!(
        "Agent recovery preparation: active pairing, exact runtime public key and PCR cut, unique prepared blob, old runtime denied"
    );
    Ok(())
}
