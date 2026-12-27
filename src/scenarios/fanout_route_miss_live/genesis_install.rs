//! A joining Station must retain an exact historical founding proof, never
//! grant current authority to its retired device or unlock pre-join history.
use arkret_models_kernel::governance::realm_join_intake::{
    PeerBootstrapFirst, PeerBootstrapPage, PeerRealmJoinBootstrapRequestBody as Bootstrap,
};

use super::*;
use crate::scenarios::_helpers::canonical_api::CanonicalApiFixture;
use crate::scenarios::agent_runtime_live::cross_station_agent_join::independent_stations;
use crate::scenarios::device_revoke_live::{DeviceAuthor, create};

const PATH: &str = "/_arkret/peer/realm-joins/bootstrap";

pub async fn run() -> Result<()> {
    crate::harness::heap_future(exercise).await
}

async fn exercise() -> Result<()> {
    let (home, governor) = independent_stations(None).await?;
    let issuer: url::Url = governor.endpoints.coauth_base_url.parse()?;
    let http = governor.http.clone();
    let fixture = CanonicalApiFixture::from_owned(
        governor.station,
        governor.controller,
        governor.http,
        governor.endpoints,
        governor.oidc_client_id,
    );
    let g = &fixture.server;
    let h = &home.station;
    let source = g.owned_database_url().context("governor database")?;
    let destination = h.owned_database_url().context("member database")?;
    let creator = crate::harness::heap_future(|| fixture.pair_sibling())
        .await
        .context("pair founding device")?;
    let realm = RealmId::new(
        create_realm_with_join_rule(&creator, "Historical founding evidence", "public", &[g, h])
            .await
            .context("found Realm from second device")?,
    )?;
    let expected = originals(source, &realm, true).await?;
    ensure!(
        expected["fact"]["device_id"] == creator.device_id,
        "Genesis was not signed by the paired device"
    );
    let author = DeviceAuthor::from_client(&fixture.client)?;
    let description = fixture
        .client
        .sdk()
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    let declared = description
        .authentication_metadata
        .account_authority
        .context("missing Account Authority")?;
    ensure!(declared.origin.as_str().parse::<url::Url>()? == issuer);
    let (event, intent) = author.revoke_intent(&creator.device_id);
    let approval: arkret_models_crypto::DeviceRevokeApproval = fixture
        .client
        .authorize(http.post(issuer.join("/_arkret/gate/account/device-revoke-approvals")?))
        .json(&intent)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    approval.validate_structural()?;
    ensure!(
        approval.account_id == intent.account_id
            && approval.revoke_event_id == event.event_id
            && approval.authorizing_device_id == intent.authorizing_device_id
    );
    let mut revoke = EventAdmissionSubmission::new(event);
    revoke.device_revoke_approval = Some(Box::new(approval));
    let revoked = create(&fixture.client, &revoke)
        .await
        .context("revoke Genesis device")?;
    let genesis: StreamCommit = serde_json::from_value(expected["commit"].clone())?;
    ensure!(revoked.committed_at > genesis.committed_at);
    let authorization = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        &fixture.client,
        &creator
            .principal
            .as_ref()
            .context("creating device")?
            .founding_authorize_event_id,
    )
    .await
    .context("read original Device admission")?;
    let fact: arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact =
        serde_json::from_value(expected["fact"].clone())?;
    ensure!(
        fact.key.authorization_ref.event_id == authorization.event.event_id
            && fact.key.authorization_ref.commit_id == authorization.commit.commit_id
            && fact.accepted_at == authorization.commit.committed_at
            && fact.accepted_at < genesis.committed_at,
        "Human Genesis changed the accepted Device authorization cut"
    );
    println!(
        "[genesis] authorization_cut_bound=1 authorization_to_genesis_ms={}",
        genesis.committed_at.as_millisecond() - fact.accepted_at.as_millisecond()
    );
    let refusal = fixture
        .issue_for_device(&creator)
        .await
        .err()
        .context("revoked device obtained another grant")?;
    let Some(arkret_http_client::Error::Api { error, .. }) =
        refusal.downcast_ref::<arkret_http_client::Error>()
    else {
        bail!("revocation was not an API decision")
    };
    ensure!(
        error.error_code() == Some(arkret_wire::ErrorCode::EndpointRevokedOrFenced)
            && error.diagnostic_code() == "device_revoked"
    );
    ensure!(
        expected == originals(source, &realm, true).await?,
        "revocation changed the retained founding proof"
    );
    println!("[genesis] paired_creator_revoked=1 live_session_refused=1 original_unchanged=1");

    prepare_join(
        &home.controller,
        realm.as_str(),
        g,
        RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64).as_str(),
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = home
        .controller
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            membership_payload(
                realm.as_str(),
                home.account.clone(),
                MembershipPayloadState::Join,
                "Historical Genesis member",
            )?,
        )
        .await?;
    let id = expected["bundle"]["endpoint_bundle_ref"]
        .as_str()
        .context("founding endpoint reference")?;
    arm_fault(destination, &realm, id).await?;
    let (joined, rollback) = tokio::join!(
        submit_and_expect_commit(
            &home.controller,
            &home.account,
            &home.controller.device_id,
            &join
        ),
        observe_rollback(destination, &realm, id),
    );
    let opening = rollback.context("failed anchor install did not roll back")?;
    let commit = joined.context("retry opening join")?;
    ensure_commit_signed_by(&commit, g)?;
    ensure!(opening == commit.commit_id.as_str() && commit.stream_position > 0);
    let page = wait_for_member_scan(&home.controller, &realm).await?;
    let floor = page.readable_floor.context("membership history floor")?;
    ensure!(
        floor.oldest_position == commit.stream_position
            && floor.floor_commit_id == commit.commit_id
            && floor.floor_reason == ReadableFloorReason::MembershipJoin
            && page
                .committed_events
                .first()
                .is_some_and(|item| item.commit() == &commit)
            && page
                .committed_events
                .iter()
                .all(|item| item.commit().stream_position >= commit.stream_position),
        "Genesis custody changed the opening membership floor"
    );
    ensure!(
        originals(destination, &realm, false).await? == expected,
        "member did not retain exact Genesis originals"
    );
    let installed = check_persisted_cut(g, destination, &commit).await?;
    let request = Bootstrap {
        request_id: RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64),
        realm_id: realm.clone(),
        member_account_id: home.account.clone(),
        membership_commit_id: commit.commit_id.clone(),
        known_endpoint_bundle_refs: vec![],
        snapshot_id: None,
        cursor: None,
        governance_generation: None,
        content_intent: None,
    };
    check_delivery(g, h, &request, &expected, &installed).await?;
    ensure!(originals(destination, &realm, false).await? == expected);
    let after = wait_for_member_scan(&home.controller, &realm).await?;
    ensure!(
        after.readable_floor.as_ref() == Some(&floor)
            && after
                .committed_events
                .first()
                .is_some_and(|item| item.commit() == &commit)
    );
    println!("[genesis] cold_install=1 original_fact_and_bundle_equal=1 floor_preserved=1");
    Ok(())
}

async fn originals(database: &str, realm: &RealmId, local: bool) -> Result<Value> {
    let url = database.to_owned();
    let event = realm.event_id().to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = db.query_one("SELECT e.envelope, c.commit_json, p.producer_source_fact
            FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk JOIN producer_signer_keys p USING (commit_id)
            WHERE e.envelope->>'event_id'=$1 AND e.state='committed' AND c.stream_position=0",&[&event])
            .context("committed position-zero original and signer fact")?;
        let fact: Value = row.get(2);
        let typed: arkret_models_kernel::authority_commit::HistoricalProducerSignerFact = serde_json::from_value(fact.clone())?;
        let id = typed.user_bundle_ref().context("Genesis user endpoint reference")?;
        let table = if local {"endpoint_authority_bundles"} else {"endpoint_remote_bundles"};
        let entry: Value = db.query_one(&format!("SELECT original FROM {table} WHERE endpoint_bundle_ref=$1"), &[&id.as_str()]).with_context(||format!("Genesis custody in {table}"))?.get(0);
        Ok(json!({"event":row.get::<_,Value>(0),"commit":row.get::<_,Value>(1),"fact":fact,"bundle":entry}))
    }).await?
}

// A sequence survives rollback. Advance it only when all four components
// are visible to the writer, then abort the actual installation transaction.
async fn arm_fault(url: &str, realm: &RealmId, id: &str) -> Result<()> {
    let (url, realm, id) = (url.to_owned(), realm.to_string(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        db.batch_execute("
            CREATE SEQUENCE genesis_install_attempt;
            CREATE TABLE genesis_fault_target (realm_id text, endpoint_ref text);
            CREATE FUNCTION fail_genesis_install() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.anchor_commit_id IS NULL AND NEW.anchor_commit_id IS NOT NULL
                AND EXISTS (SELECT 1 FROM genesis_fault_target t JOIN endpoint_remote_bundles b
                    ON b.endpoint_bundle_ref=t.endpoint_ref WHERE t.realm_id=NEW.realm_id)
                AND EXISTS (SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                    JOIN producer_signer_keys p ON p.commit_id=c.commit_id
                    WHERE c.realm_id=NEW.realm_id AND c.stream_position=0 AND e.state='committed'
                    AND p.producer_source_fact IS NOT NULL)
                AND EXISTS (SELECT 1 FROM realm_state_snapshots WHERE realm_id=NEW.realm_id)
                AND EXISTS (SELECT 1 FROM replica_authorization_cuts WHERE realm_id=NEW.realm_id)
                THEN
                    PERFORM nextval('genesis_install_attempt');
                    RAISE EXCEPTION 'injected failure after Genesis install';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER fail_genesis_install AFTER UPDATE OF anchor_commit_id ON replica_stream_anchors
                FOR EACH ROW EXECUTE FUNCTION fail_genesis_install();")?;
        db.execute("INSERT INTO genesis_fault_target VALUES ($1,$2)", &[&realm,&id])?;
        Ok(())
    }).await?
}

async fn observe_rollback(url: &str, realm: &RealmId, id: &str) -> Result<String> {
    let event_id = realm.event_id().to_string();
    let (url, realm, id) = (url.to_owned(), realm.to_string(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let start = Instant::now();
        while !db.query_one("SELECT is_called FROM genesis_install_attempt", &[])?.get::<_,bool>(0) {
            if start.elapsed() > Duration::from_secs(20) {
                let anchors:i64=db.query_one("SELECT count(*) FROM replica_stream_anchors WHERE realm_id=$1",&[&realm])?.get(0);
                bail!("anchor transaction did not reach the injected failure, anchors={anchors}");
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        let mut tx = db.transaction()?;
        tx.batch_execute("SET LOCAL lock_timeout='5s'; DROP TRIGGER fail_genesis_install ON replica_stream_anchors")?;
        let row = tx.query_one("SELECT join_commit_id FROM replica_stream_anchors WHERE realm_id=$1
            AND anchor_commit_id IS NULL AND anchor_stream_position IS NULL AND anchored_at IS NULL
            AND pin_snapshot_disclosure IS NULL", &[&realm]).context("opening anchor must still be pending")?;
        for table in ["realm_state_snapshots","replica_authorization_cuts","replica_authorization_rows"] {
            let n:i64=tx.query_one(&format!("SELECT count(*) FROM {table} WHERE realm_id=$1"), &[&realm])?.get(0);
            ensure!(n==0, "failed install left {table} rows");
        }
        let clean:bool=tx.query_one("SELECT
            NOT EXISTS(SELECT 1 FROM endpoint_remote_bundles WHERE endpoint_bundle_ref=$1)
            AND NOT EXISTS(SELECT 1 FROM stream_commits WHERE realm_id=$2 AND stream_position=0)
            AND NOT EXISTS(SELECT 1 FROM canonical_events WHERE realm_id=$2 AND envelope->>'event_id'=$3)",
            &[&id,&realm,&event_id])?.get(0);
        ensure!(clean, "failed install retained a Genesis original or certificate");
        tx.batch_execute("DROP FUNCTION fail_genesis_install(); DROP TABLE genesis_fault_target; DROP SEQUENCE genesis_install_attempt")?;
        tx.commit()?;
        println!("[genesis] aborted_after_anchor_write=1 pending_preserved=1 zero_partial_install=1");
        Ok(row.get::<_,String>(0))
    }).await?
}

async fn peer(
    g: &ArkretServer,
    h: &ArkretServer,
    request: &Bootstrap,
    expected: StatusCode,
) -> Result<Value> {
    let (status, bytes) = g
        .signed_peer_post(
            h,
            PATH,
            &arkret_canonical::canonical_json_bytes(request)?,
            g.service_id(),
        )
        .await?;
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        status == expected,
        "bootstrap expected {expected}, got {status}, type={}",
        value["type"]
    );
    Ok(value)
}

async fn check_delivery(
    g: &ArkretServer,
    h: &ArkretServer,
    request: &Bootstrap,
    expected: &Value,
    installed: &arkret_wire::RealmStateSnapshot,
) -> Result<()> {
    let cold = peer(g, h, request, StatusCode::OK)
        .await
        .context("cold delivery")?;
    let first: PeerBootstrapFirst = serde_json::from_value(cold.clone())?;
    let entry = first
        .validate_genesis_endpoint_evidence(&[])?
        .context("missing cold Genesis original")?;
    ensure!(
        first.request_id == request.request_id
            && serde_json::to_value(entry)? == expected["bundle"]
            && serde_json::to_value(&first.producer_signer_fact)? == expected["fact"]
            && serde_json::to_value(&first.authority_bundle.genesis_event)? == expected["event"]
            && serde_json::to_value(&first.authority_bundle.genesis_commit)? == expected["commit"]
    );
    let mut cached = request.clone();
    cached.request_id =
        RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
    cached
        .known_endpoint_bundle_refs
        .push(entry.endpoint_bundle_ref.clone());
    let hit = peer(g, h, &cached, StatusCode::OK)
        .await
        .context("cached delivery")?;
    ensure!(
        hit.get("endpoint_auth_bundles").is_none()
            && hit["producer_signer_fact"] == expected["fact"]
    );
    let warm: PeerBootstrapFirst = serde_json::from_value(hit)?;
    ensure!(
        warm.validate_genesis_endpoint_evidence(&cached.known_endpoint_bundle_refs)?
            .is_none()
    );
    ensure!(
        first
            .validate_genesis_endpoint_evidence(&cached.known_endpoint_bundle_refs)
            .is_err()
    );
    ensure!(warm.validate_genesis_endpoint_evidence(&[]).is_err());
    // The member holds a genuine, statically verified endpoint of its own.
    // Its bytes and identifier must not be accepted for the founder.
    let url = h
        .owned_database_url()
        .context("member database")?
        .to_owned();
    let other = tokio::task::spawn_blocking(move || -> Result<arkret_wire::EndpointAuthBundleEntry> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let row:Value=db.query_one("SELECT original FROM endpoint_authority_bundles ORDER BY endpoint_bundle_ref LIMIT 1",&[])?.get(0);
        Ok(serde_json::from_value(row)?)
    }).await??;
    other.validate_content_address()?;
    ensure!(other.bundle.account_id != entry.bundle.account_id);
    let mut mutated = first.clone();
    mutated.endpoint_auth_bundles = vec![other.clone()];
    ensure!(mutated.validate_genesis_endpoint_evidence(&[]).is_err());
    mutated.endpoint_auth_bundles[0].endpoint_bundle_ref = entry.endpoint_bundle_ref.clone();
    ensure!(mutated.validate_genesis_endpoint_evidence(&[]).is_err());
    mutated.endpoint_auth_bundles = vec![entry.clone(), other.clone()];
    ensure!(mutated.validate_genesis_endpoint_evidence(&[]).is_err());
    let mut mismatched = other.clone();
    mismatched.endpoint_bundle_ref = entry.endpoint_bundle_ref.clone();
    let other = other.endpoint_bundle_ref;
    let mut miss = request.clone();
    miss.request_id =
        RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
    miss.known_endpoint_bundle_refs.push(other);
    let wrong: PeerBootstrapFirst =
        serde_json::from_value(peer(g, h, &miss, StatusCode::OK).await?)?;
    ensure!(
        wrong.validate_genesis_endpoint_evidence(&miss.known_endpoint_bundle_refs)? == Some(entry)
    );
    let generation = first.snapshot.manifest.governance_generation;
    let mut assembly = first.snapshot.start()?;
    let mut count = 0;
    while let Some((id, token)) = assembly.continuation()? {
        let mut next = request.clone();
        next.snapshot_id = Some(id.clone());
        next.cursor = Some(token.to_owned());
        next.governance_generation = Some(generation);
        next.known_endpoint_bundle_refs
            .clone_from(&cached.known_endpoint_bundle_refs);
        ensure!(next.validate_selectors().is_err());
        let problem: arkret_wire::Problem =
            serde_json::from_value(peer(g, h, &next, StatusCode::UNPROCESSABLE_ENTITY).await?)?;
        ensure!(problem.code() == arkret_wire::ErrorCode::SCHEMA_VIOLATION);
        next.known_endpoint_bundle_refs.clear();
        let mut wire = peer(g, h, &next, StatusCode::OK).await?;
        ensure!(wire.get("endpoint_auth_bundles").is_none());
        let page: PeerBootstrapPage = serde_json::from_value(wire.clone())?;
        ensure!(page.request_id == request.request_id);
        wire["endpoint_auth_bundles"] = cold["endpoint_auth_bundles"].clone();
        ensure!(serde_json::from_value::<PeerBootstrapPage>(wire).is_err());
        assembly.push(page.snapshot_page)?;
        count += 1;
    }
    let snapshot = assembly.finish()?;
    ensure!(count > 0 && snapshot.realm_id == request.realm_id);
    ensure!(
        snapshot.current_state_entries == installed.current_state_entries
            && snapshot.visible_stream_heads == installed.visible_stream_heads
            && snapshot.retention_and_history_floor == installed.retention_and_history_floor,
        "installed snapshot differs from the unchanged governor cut"
    );
    println!(
        "[genesis] exact_cache=1 unrelated_cache_miss=1 continuation_pages={count} forbidden_hints_and_dictionary=1"
    );
    for fault in [None, Some(serde_json::to_value(mismatched)?)] {
        unavailable_source(g, h, &cached, fault).await?;
    }
    println!("[genesis] source_unavailable_503=4 cached_claim_cannot_mask_loss=1");
    Ok(())
}

// Remove or corrupt only the owned governor's retained original. Restore it
// even if a negative request fails, then verify the exact original is served.
async fn unavailable_source(
    g: &ArkretServer,
    h: &ArkretServer,
    cached: &Bootstrap,
    fault: Option<Value>,
) -> Result<()> {
    let database = g
        .owned_database_url()
        .context("governor database")?
        .to_owned();
    let url = database.clone();
    let id = cached.known_endpoint_bundle_refs[0].to_string();
    let row=tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let mut tx=db.transaction()?;
        let saved: Value=tx.query_one(
            "DELETE FROM endpoint_authority_bundles b WHERE endpoint_bundle_ref=$1 RETURNING to_jsonb(b)",&[&id]
        )?.get(0);
        if let Some(bytes)=fault {
            let mut changed=saved.clone();
            changed["original"]=bytes;
            tx.execute("INSERT INTO endpoint_authority_bundles SELECT * FROM jsonb_populate_record(NULL::endpoint_authority_bundles,$1)", &[&changed])?;
        }
        tx.commit()?;
        Ok(saved)
    }).await??;
    let failure = async {
        let mut request = cached.clone();
        // A caller from the wrong Station must not learn whether evidence exists.
        peer(g, g, &request, StatusCode::NOT_FOUND).await?;
        for _ in 0..2 {
            request.request_id =
                RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
            let problem: arkret_wire::Problem = serde_json::from_value(
                peer(g, h, &request, StatusCode::SERVICE_UNAVAILABLE).await?,
            )?;
            problem.validate()?;
            ensure!(
                problem.status == 503
                    && problem.code() == arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE
                    && problem.diagnostic_code() == "revision_unavailable",
                "missing Genesis original returned {}",
                problem.diagnostic_code()
            );
            request.known_endpoint_bundle_refs.clear();
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let expected = row["original"].clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        ensure!(db.execute("INSERT INTO endpoint_authority_bundles SELECT * FROM jsonb_populate_record(NULL::endpoint_authority_bundles,$1)
            ON CONFLICT(endpoint_bundle_ref) DO UPDATE SET original=excluded.original", &[&row])?==1);
        Ok(())
    }).await??;
    failure?;
    let mut restored = cached.clone();
    restored.known_endpoint_bundle_refs.clear();
    restored.request_id =
        RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
    let recovered = peer(g, h, &restored, StatusCode::OK).await?;
    ensure!(recovered["endpoint_auth_bundles"] == json!([expected]));
    Ok(())
}

/// Bootstrap signs on demand. Verify the retained manifest with the
/// governor's configured public key and reassemble the actual persisted pages.
async fn check_persisted_cut(
    governor: &ArkretServer,
    destination: &str,
    join: &StreamCommit,
) -> Result<arkret_wire::RealmStateSnapshot> {
    let snapshot_method = DidUrl::new(format!("{}#station-signing", governor.service_did()))
        .map_err(anyhow::Error::msg)?;
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: governor
            .federation_signing_key()?
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let (destination, join) = (destination.to_owned(), join.clone());
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut member = postgres::Client::connect(&destination, postgres::NoTls)?;
        let row = member.query_one(
            "SELECT s.snapshot_id, a.anchor_commit_id, a.anchor_stream_position
             FROM replica_stream_anchors a
             JOIN realm_state_snapshots s ON s.snapshot_id=a.pin_snapshot_disclosure->>'snapshot_id' AND s.realm_id=a.realm_id
             JOIN replica_authorization_cuts c ON c.realm_id=a.realm_id AND c.head_commit_id=a.anchor_commit_id
              AND c.head_stream_position=a.anchor_stream_position
             WHERE a.join_commit_id=$1 AND a.anchored_at IS NOT NULL",
             &[&join.commit_id.as_str()],
        ).context("certified snapshot is not bound to the actual installed cut")?;
        let id: String=row.get(0);
        let head: String=row.get(1);
        let position: i64=row.get(2);
        let body:Value = member.query_one(
            "SELECT snapshot_json FROM realm_state_snapshots WHERE snapshot_id=$1", &[&id]
        )?.get(0);
        let manifest: arkret_wire::SnapshotManifest=serde_json::from_value(body)?;
        let pages = member.query(
            "SELECT page_index, entries FROM realm_state_snapshot_pages WHERE snapshot_id=$1 ORDER BY page_index", &[&id]
        )?;
        ensure!(!pages.is_empty() && pages.len()==manifest.page_digests.len());
        ensure!(manifest.snapshot_id.as_str()==id, "anchor references another manifest");
        ensure!(manifest.signature.verification_method==snapshot_method, "snapshot was not signed by the governing Station method");
        ensure!(manifest.visible_stream_heads.iter().any(|h|
            h.stream_ref==join.stream_ref && h.commit_id.as_str()==head && h.stream_position==position as u64));
        ensure!(manifest.retention_and_history_floor.stream_floors.iter().any(|f|
            f.stream_ref==join.stream_ref && f.oldest_position==join.stream_position));
        let snapshot_id=manifest.snapshot_id.clone();
        // A local continuation marker keeps assembly checks identical to the wire.
        let marker=|| "ak:cursor:AA".to_owned();
        let mut assembly=arkret_wire::SnapshotFirst {manifest,page:None,next_cursor:Some(marker())}.start()?;
        for (index,row) in pages.iter().enumerate(){
            assembly.push(arkret_wire::SnapshotPage {
                snapshot_id: snapshot_id.clone(),
                page_index:u16::try_from(row.get::<_,i32>(0))?,
                entries:serde_json::from_value(row.get(1))?,
                next_cursor:(index+1<pages.len()).then(marker),
            })?;
        }
        let held=assembly.finish()?;
        held.validate_coverage()?;
        let unsigned=arkret_canonical::unsigned_value(&held,&["signature"])?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &held.signature,&unsigned,arkret_wire::DetachedSignatureContext::RealmSnapshot,&public,
        )?;
        println!("[genesis] signed_manifest_and_pages_verified=1 anchor_matches_cut=1");
        Ok(held)
    }).await?
}
