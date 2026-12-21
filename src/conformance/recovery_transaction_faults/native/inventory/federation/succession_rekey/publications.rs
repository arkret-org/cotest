//! Two independent, successful forwards from an Account Station to the Realm governor.
use arkret_event_draft::EventPayloadExt as _;
use arkret_mls::{
    MlsGovernanceBindingPublicState, MlsPublicGroupTracker, MlsPublicHandshakeTransition,
};

use super::*;

const FIXTURE: &str = "federation-authority-forward-mls-material-fixture.json";

fn variant(name: &str) -> Result<Value> {
    let fixture = crate::conformance::load_fixture_value(FIXTURE)?;
    ensure!(
        fixture["runner"]["entrypoint"]
            == crate::conformance::authority_forward_mls_material::ENTRYPOINT
    );
    let group = fixture["cases"]
        .as_array()
        .context("material cases")?
        .iter()
        .find(|row| row["case_id"] == "every_commit_publishes_exact_post_state")
        .context("Commit publication group")?;
    let row = group["variants"]
        .as_array()
        .context("Commit variants")?
        .iter()
        .find(|row| row["variant_id"] == name)
        .context("registered positive variant")?;
    ensure!(
        row["operation_id"] == "ak.peer.events.command.submit.v1"
            && row["submission_kind"] == "authority_forward"
            && row["event_kind"] == "ak.mls.commit"
            && row["carried"] == "exact_post_state"
    );
    Ok(row.clone())
}

async fn blob_count(db: &str, event: &Event) -> Result<i64> {
    let payload = event.as_mls_commit()?;
    let info = payload.group_info_ref().to_string();
    let tree = payload.ratchet_tree_ref().to_string();
    query(db, move |db| {
        Ok(db
            .query_one(
                "SELECT count(*) FROM blobs WHERE id IN ($1,$2)",
                &[&info, &tree],
            )?
            .get(0))
    })
    .await
}

async fn publish_and_verify(
    material: &arkret_wire::MlsGroupStateMaterial,
    governor: &ActualAgentDeployment,
    origin: &ArkretServer,
    member: &Member,
    base: &Baseline,
    event: &Event,
    row: &Value,
) -> Result<CommittedEventFullView> {
    let db = governor
        .station
        .owned_database_url()
        .context("governing database")?;
    ensure!(member.client.service_id() != governor.station.service_id().as_str());
    ensure!(
        blob_count(db, event).await? == 0,
        "the governor already has these publication objects"
    );
    publication_diagnostic(&governor.station, origin, event, row, "before", None).await?;
    let result = welcome::submit_mls_commit(material, member, event, &[]).await;
    publication_diagnostic(
        &governor.station,
        origin,
        event,
        row,
        "after",
        result.as_ref().err(),
    )
    .await?;
    let commit = result?;
    human::ensure_commit_signed_by(&commit, &governor.station)?;
    let governor_member =
        Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let accepted = accepted_full_view(&governor_member.client, &event.event_id).await?;
    ensure!(accepted.commit == commit && accepted.event == *event);
    verify_original(&accepted, member)?;
    availability::unique_winner(db, &accepted).await?;
    let next = super::super::super::rekey::successor(&base.group, &accepted)?;
    check_current(db, &next).await?;
    let base_selector = material_request(&governor_member, &base.group, &base.original)?;
    let prior = base
        .material
        .validate_for_request(&base_selector.as_peer_request())?;
    let mut tracker = MlsPublicGroupTracker::from_external(
        &prior.group_info_bytes,
        &prior.ratchet_tree_bytes,
        base_selector
            .effective_scope
            .canonical_mls_group_id()?
            .as_str(),
        base.group.epoch,
    )?;
    let payload = accepted.event.as_mls_commit()?;
    let bytes = arkret_canonical::base64url_decode(payload.commit_base64url())?;
    let transition = if let Some(recovery) = payload.recovery_binding() {
        ensure!(row["recovery_authorization"] == "accepted_exact_replacement_inventory");
        let current = MlsGovernanceBindingPublicState::new(
            base.group.effective_scope.clone(),
            Some(base.group.current_mls_commit_event_ref.clone()),
            base.group.epoch,
            base.group.current_key_access_revision,
        );
        tracker.process_recovery_external_commit(
            &bytes,
            recovery,
            &current,
            payload.governance_binding(),
        )?
    } else {
        ensure!(row["recovery_authorization"] == "not_applicable");
        tracker.process_public_handshake(&bytes)?
    };
    let MlsPublicHandshakeTransition::Commit {
        sender_class,
        previous_epoch,
        epoch,
        ..
    } = transition
    else {
        anyhow::bail!("expected an RFC 9420 Commit")
    };
    ensure!(
        row["sender_class"] == sender_class.descriptor().canonical_id
            && previous_epoch == base.group.epoch
            && epoch == next.epoch
    );
    let selector = material_request(&governor_member, &next, &accepted)?;
    let response = governor_member
        .client
        .sdk()
        .self_mls_group_state_material(&selector)
        .await?;
    let published = response.validate_for_request(&selector.as_peer_request())?;
    tracker.verify_publication(&published.group_info_bytes, &published.ratchet_tree_bytes)?;
    let (events, commits) = availability::occurrences(db, &accepted.event.event_id).await?;
    ensure!(events == 1);
    let blobs = blob_count(db, &accepted.event).await?;
    ensure!(
        row["expected"]
            == json!({"decision":"accept","status":"committed","forwarded":true,"stream_commits":commits,"public_blobs":blobs})
    );
    eprintln!(
        "{} governor={} commit={} epoch={} group_info={} ratchet_tree={} commits={} blobs={}",
        row["name"],
        governor.station.service_id(),
        commit.commit_id,
        epoch,
        selector.group_info_ref,
        selector.ratchet_tree_ref,
        commits,
        blobs
    );
    Ok(accepted)
}

pub async fn forwarded_member_post_state() -> Result<()> {
    let row = variant("member_exact_post_state")?;
    let (home, governor) =
        crate::harness::heap_future(|| cross_station_agent_join::independent_stations(None))
            .await?;
    let (base, mut group) = crate::harness::heap_future(|| setup(&governor, &home)).await?;
    let member = Member::from_client(home.controller.clone(), home.account.clone())?;
    let realm = base.group.effective_scope.require_realm_id()?;
    let grant = governor
        .controller
        .grant_realm_actions_to_client(realm.as_str(), &member.client, &["ak.mls.commit"])
        .await?;
    let grant_event =
        arkret_wire::EventId::from_token_bytes(arkret_wire::GrantId::new(grant)?.token_bytes())?;
    let accepted_grant = accepted_full_view(&governor.controller, &grant_event).await?;
    human::wait_for_signed_member_cut(
        &member.client,
        &governor.controller,
        governor.station.service_id(),
        realm.as_str(),
        &accepted_grant.commit,
    )
    .await?;
    let binding = arkret::MlsGovernanceBindingPayload::new(
        base.group.effective_scope.clone(),
        Some(base.original.event.event_id.clone()),
        base.group.epoch,
        base.group.epoch + 1,
        base.group.current_key_access_revision,
    )?;
    let update = group.self_update_commit_with_governance_binding(&binding)?;
    let (payload, material) = mls::commit_payload_with_public_material(
        &group,
        base.original.event.event_id.clone(),
        base.group.current_key_access_revision,
        &update,
        binding,
    )?;
    let event = member
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let accepted = crate::harness::heap_future(|| {
        publish_and_verify(
            &material,
            &governor,
            &home.station,
            &member,
            &base,
            &event,
            &row,
        )
    })
    .await?;
    ensure!(group.install_accepted_commit(&accepted, &base.group)? == base.group.epoch + 1);
    Ok(())
}

pub async fn forwarded_recovery_post_state() -> Result<()> {
    let row = variant("new_member_commit_exact_post_state")?;
    let (home, governor) =
        crate::harness::heap_future(|| cross_station_agent_join::independent_stations(None))
            .await?;
    let (base, _) = crate::harness::heap_future(|| setup(&governor, &home)).await?;
    let account = home.account.clone();
    let issuer = home.coauth.base_url().to_owned();
    let http = home.http.clone();
    let mut fixture = CanonicalApiFixture::from_owned(
        home.station,
        home.controller,
        home.http,
        home.endpoints,
        home.oidc_client_id,
    );
    let keys = recovery::prepare_recovery_authority(&fixture.client).await?;
    let (member, inventory) =
        crate::harness::heap_future(|| recover(&mut fixture, &http, &issuer, &account, &keys))
            .await?;
    let source = entry(&inventory, &base.group)?;
    crate::scenarios::_helpers::recovery_scope::reconcile_participating_scope(
        &member.client,
        &inventory,
        source,
    )
    .await?;
    let recovery = ContentRecoveryBinding {
        replacement: inventory.replacement.clone(),
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        base_group_state_ref: base.group.current_mls_commit_event_ref.clone(),
        expected_epoch: base.group.epoch,
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(&inventory)?,
    };
    human::wait_for_signed_member_cut(
        &member.client,
        &governor.controller,
        governor.station.service_id(),
        base.group.effective_scope.require_realm_id()?.as_str(),
        &base.original.commit,
    )
    .await?;
    let selected = material_request(&member, &base.group, &base.original)?;
    let public = member
        .client
        .sdk()
        .self_mls_group_state_material(&selected)
        .await?;
    public.validate_for_request(&selected.as_peer_request())?;
    let (pending, event) =
        replacement::external_candidate(&member, &base.original, &base.group, &public, &recovery)
            .await?;
    let (info, tree) = pending.public_group_state_bytes()?;
    let material = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let accepted = crate::harness::heap_future(|| {
        publish_and_verify(
            &material,
            &governor,
            &fixture.server,
            &member,
            &base,
            &event,
            &row,
        )
    })
    .await?;
    original_source(
        governor
            .station
            .owned_database_url()
            .context("governor database")?,
        &accepted,
        &inventory,
    )
    .await?;
    Ok(())
}

async fn publication_diagnostic(
    governor: &ArkretServer,
    origin: &ArkretServer,
    event: &Event,
    row: &Value,
    phase: &str,
    error: Option<&anyhow::Error>,
) -> Result<()> {
    let Some(directory) = std::env::var_os("COTEST_ARTIFACT_DIR") else {
        return Ok(());
    };
    let state = |station: &ArkretServer| {
        let database = station
            .owned_database_url()
            .map(str::to_owned)
            .context("publication diagnostic database");
        let realm = event.require_realm_id().expect("Realm fixture").to_string();
        let event_id = event.event_id.to_string();
        async move {
            let database = database?;
            query(&database, move |db| {
                let mut transaction = db.build_transaction().isolation_level(postgres::IsolationLevel::RepeatableRead).read_only(true).start()?;
                let mut values = serde_json::Map::new();
                for table in ["stream_commits", "replica_stream_anchors", "replica_authorization_rows", "replica_authorization_cuts"] {
                    let sql = format!("SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb) FROM {table} r WHERE realm_id=$1");
                    values.insert(table.into(), transaction.query_one(&sql, &[&realm])?.get(0));
                }
                values.insert("forward_attempts".into(), transaction.query_one("SELECT coalesce(jsonb_agg(to_jsonb(a)),'[]'::jsonb) FROM authority_forward_attempts a JOIN canonical_events e ON e.pk=a.event_pk WHERE e.envelope->>'event_id'=$1", &[&event_id])?.get(0));
                transaction.commit()?;
                Ok(Value::Object(values))
            }).await
        }
    };
    let value = json!({
        "event": event, "phase": phase, "error": error.map(|error| format!("{error:#}")),
        "governor": state(governor).await?, "origin": state(origin).await?,
        "runtime_evidence_credit": 0,
    });
    let name = row["name"]
        .as_str()
        .context("diagnostic canonical variant")?;
    ensure!(
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    );
    let path =
        std::path::PathBuf::from(directory).join(format!("mls-publication-{name}-{phase}.json"));
    std::fs::write(&path, serde_json::to_vec_pretty(&value)?)?;
    println!("[native-mls-publication-diagnostic] {}", path.display());
    Ok(())
}
