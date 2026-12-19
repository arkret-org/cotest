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
    let paired = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_direct_paired(
            station,
            &issuer,
            (&deployment.controller, &deployment.account),
            "recover-agent",
            approved.clone(),
            None,
        )
    })
    .await
    .context("provision original Agent and authorize its first runtime in the control PCR")?;
    let mut first =
        crate::harness::heap_future(|| AgentRuntimeSession::issue_paired(station, issuer, paired))
            .await?;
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
    let event = &material.submission.event;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            deployment
                .controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &material.submission,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("replacement ak.agent.key.authorize was not accepted: {outcome:?}");
    };
    ensure!(commit.event_ref == event.event_id);
    let payload = AgentKeyAuthorizePayload::try_from(event)?;
    coauth_session_evidence::assert_native_authorization_not_mirrored(
        &deployment.coauth.pg.connect_url,
        &commit.event_ref,
    )
    .await
    .context("the replacement authorization remains native to the Agent PCR")?;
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
            &commit.event_ref,
            &payload.verification_method,
            &material.key,
            operations,
            arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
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
        // Reconcile originates from the replacement's private recovery episode,
        // not its separate project-scoped MLS session.
        private.insert(ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1);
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
        let row = db.query_one("SELECT (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk JOIN agent_producer_signer_keys s ON s.commit_id=c.commit_id WHERE e.envelope->>'event_id'=$1 AND e.state='committed' AND s.self_admission_kind='agent_pcr_controller'), (SELECT state FROM content_recovery_episodes WHERE authorization_event_ref=$1), (SELECT count(*) FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1)", &[&native_auth])?;
        let accepted: i64 = row.get(0);
        let episode: Option<String> = row.get(1);
        let inventories: i64 = row.get(2);
        eprintln!("replacement source: native_authorization={accepted} episode={episode:?} inventories={inventories}");
        ensure!(accepted == 1 && episode.is_some(), "the accepted replacement has no native recovery episode");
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
                    == (arkret_wire::EndpointId::AgentRuntime {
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
    let read = || replacement.get(&format!("/_arkret/self/blobs/{}", reference.as_str()));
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
        let controller_preparation: ContentRecoveryPreparation = serde_json::from_value(
            expect_json(deployment.controller.get(&url), StatusCode::OK).await?,
        )?;
        ensure!(controller_preparation == observed);
        let successor = AgentRuntimeSession {
            endpoint_bundle: material.endpoint_bundle.clone(),
            verification_method: payload.verification_method,
            key_authorization: event.event_id.clone(),
            runtime: group_reader,
            runtime_key: material.key,
            issuer_request: None,
            ..first
        };
        eprintln!("authorized_roster_stage=replacement_inventory");
        let remote = remote.context("the current endpoint roster requires a remote Realm")?;
        return crate::harness::heap_future(|| {
            remote.recover(&successor, &replacement, &inventory, false, &[])
        })
        .await;
    }
    for response in [
        first.runtime.get(&url).send().await?,
        first
            .runtime
            .get(&format!("/_arkret/self/blobs/{}", reference.as_str()))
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
                .get(&format!("/_arkret/self/blobs/{}", reference.as_str()))
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND,
        "a different holder could distinguish the private Agent preparation"
    );
    eprintln!(
        "prepared inventory: replacement read the addressed bytes, superseded runtime and unrelated account denied on both resources"
    );
    let controller_preparation: ContentRecoveryPreparation = serde_json::from_value(
        expect_json(deployment.controller.get(&url), StatusCode::OK)
            .await
            .context("current Human controller reads the Agent recovery cut")?,
    )?;
    ensure!(
        controller_preparation == observed
            && deployment
                .controller
                .get(&format!("/_arkret/self/blobs/{}", reference.as_str()))
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?
                == bytes,
        "original controller did not read exactly this Agent's inventory"
    );
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: observed.pcr_cut.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 64,
    };
    let sdk = deployment.controller.sdk();
    let originals = sdk
        .scan_commit_stream(&scan)
        .await
        .context("current controller scanning the registered Agent PCR")?;
    originals.validate_for_request(&scan)?;
    let accepted = sdk
        .committed_event_get(&event.event_id)
        .await
        .context("current controller reading the replacement authorization original")?;
    let arkret_wire::CommittedEventView::Full(ref full) = accepted else {
        anyhow::bail!("controller Agent original withheld")
    };
    ensure!(
        full.event == *event
            && full.commit.commit_id == observed.pcr_cut.commit_id
            && originals.committed_events.contains(&accepted),
        "controller did not retain the original signed Agent authorization"
    );
    let first_authorization = sdk.committed_event_get(&first.key_authorization).await?;
    let original = first_authorization
        .reducer_input()
        .context("first Agent authorization original")?;
    let prior = AgentKeyAuthorizePayload::try_from(original)?;
    ensure!(
        originals.committed_events.contains(&first_authorization)
            && prior.agent_id == first.agent_account.principal_id
            && prior.verification_method == first.verification_method
            && prior.public_key.key.as_str()
                == arkret_canonical::base64url_encode(first.runtime_key.verifying_key().as_bytes())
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
            == StatusCode::NOT_FOUND,
        "a different controller could distinguish an Agent original"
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
        let count:i64=conn.query_one("SELECT count(*) FROM content_recovery_episodes e JOIN content_recovery_inventory_blobs b USING (authorization_event_ref) JOIN stream_commits c ON c.commit_id=e.agent_authorization_commit_id JOIN agent_producer_signer_keys s ON s.commit_id=c.commit_id WHERE e.authorization_event_ref=$1 AND s.self_admission_kind='agent_pcr_controller' AND e.transaction_id IS NULL",&[&id])?.get(0);
        ensure!(count==1,"Agent native replacement did not yield exactly one inventory");
        Ok(())
    }).await??;
    let successor = AgentRuntimeSession {
        endpoint_bundle: material.endpoint_bundle.clone(),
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
            remote.recover(&successor, &replacement, &inventory, true, &denied_readers)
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
