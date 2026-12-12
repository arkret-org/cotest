//! Exact native replay must recover a retired reader cut without new acceptance.
use super::*;

fn ordered_rows(rows: &[Value]) -> Result<Vec<String>> {
    let mut rows = rows
        .iter()
        .map(arkret_canonical::canonical_json_string)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.sort();
    Ok(rows)
}

fn current_rows(footprint: &Value, realm: &RealmId) -> Result<Vec<String>> {
    let rows = footprint["acceptance"]["replica_authorization_rows"]
        .as_array()
        .context("reader current rows")?;
    let mut values = Vec::new();
    for row in rows.iter().filter(|row| row["realm_id"] == realm.as_str()) {
        let mut value = serde_json::Map::new();
        for name in [
            "realm_id",
            "selector",
            "current_commit_id",
            "current_stream_position",
            "source_stream_ref",
            "value",
        ] {
            value.insert(
                name.to_owned(),
                row.get(name)
                    .with_context(|| format!("reader row lacks {name}"))?
                    .clone(),
            );
        }
        values.push(Value::Object(value));
    }
    ensure!(!values.is_empty(), "reader current is empty");
    ordered_rows(&values)
}

fn snapshot_state(snapshot: &arkret_wire::RealmStateSnapshot) -> Result<Value> {
    Ok(json!({
        "realm_id": snapshot.realm_id,
        "governance_generation": snapshot.governance_generation,
        "purpose": snapshot.purpose,
        "history_basis": snapshot.history_basis,
        "heads": ordered_rows(&snapshot.visible_stream_heads.iter().map(serde_json::to_value).collect::<std::result::Result<Vec<_>, _>>()?)?,
        "entries": ordered_rows(&snapshot.current_state_entries.iter().map(serde_json::to_value).collect::<std::result::Result<Vec<_>, _>>()?)?,
        "floors": snapshot.retention_and_history_floor,
    }))
}

async fn verified_snapshot(
    scene: &Scene,
    publication: &Publication,
    commit: &StreamCommit,
) -> Result<arkret_wire::RealmStateSnapshot> {
    let snapshot = crate::scenarios::human_device_producer_live::wait_for_member_snapshot(
        &scene.publisher.client,
        &publication.realm,
    )
    .await?;
    snapshot.require_full_recovery()?;
    crate::scenarios::strand_watch_live::verify_governing_snapshot(
        &scene.governor.controller,
        scene.governor.station.service_id(),
        &snapshot,
    )
    .await?;
    ensure!(
        snapshot.realm_id.as_ref() == Some(&publication.realm)
            && snapshot.visible_stream_heads.iter().any(|head| {
                head.stream_ref == commit.stream_ref
                    && head.stream_position == commit.stream_position
                    && head.commit_id == commit.commit_id
            })
    );
    Ok(snapshot)
}

async fn delivered(url: &str) -> Result<()> {
    use std::time::Duration;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let url = url.to_owned();
        let pending: i64 = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db
                .query_one(
                    "SELECT count(*) FROM federation_outbox WHERE state!='delivered'",
                    &[],
                )?
                .get(0))
        })
        .await??;
        if pending == 0 {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "scene delivery did not finish before the recovery observation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(super) async fn verify(
    scene: &Scene,
    publication: &Publication,
    commit: &StreamCommit,
) -> Result<()> {
    let governor = scene
        .governor
        .station
        .owned_database_url()
        .context("governor DB")?;
    let origin = scene
        .forwarding
        .station
        .owned_database_url()
        .context("origin DB")?;
    let before_snapshot = verified_snapshot(scene, publication, commit).await?;
    delivered(governor).await?;
    delivered(origin).await?;
    let before = scene.submission_diagnostic(publication).await?;
    let url = origin.to_owned();
    let realm = publication.realm.to_string();
    // Reproduce precisely the derived-cache retirement used by native replica
    // advancement. The accepted Events, Commits, blobs and journal remain real.
    let deleted = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let mut tx = db.transaction()?;
        let cuts = tx.execute("DELETE FROM replica_authorization_cuts WHERE realm_id=$1", &[&realm])?;
        let rows = tx.execute("DELETE FROM replica_authorization_rows WHERE realm_id=$1 AND selector->>'kind' IN ('realm_authority_root','realm_policy_bundle')", &[&realm])?;
        tx.commit()?;
        ensure!(cuts == 1 && rows > 0, "reader retirement fault did not remove its intended cache");
        Ok((cuts, rows))
    }).await??;
    let retired = scene.submission_diagnostic(publication).await?;
    let response = scene
        .publisher
        .client
        .post("/_arkret/self/events")
        .canonical_json(
            &arkret_wire::EventAdmissionSubmission::with_genesis_material(
                publication.event.clone(),
                arkret_wire::MlsGroupStateMaterial::from_bytes(
                    &publication.info,
                    &publication.tree,
                ),
            ),
        )?
        .send()
        .await?;
    let status = response.status();
    let value: Value = response.json().await?;
    let after = scene.submission_diagnostic(publication).await?;
    if let Some(directory) = std::env::var_os("COTEST_ARTIFACT_DIR") {
        let path = std::path::PathBuf::from(directory).join("genesis-reader-cut-recovery.json");
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?
            .write_all(&serde_json::to_vec_pretty(
                &json!({"event":publication.event,"commit":commit,
                "fault":{"derived_cuts_deleted":deleted.0,"derived_rows_deleted":deleted.1},
                "before":before,"retired":retired,"after":after,"before_snapshot":before_snapshot,
                "http_status":status.as_u16(),"response":value,"diagnostic_runtime_credit":0}),
            )?)?;
        println!("[native-mls-reader-recovery-diagnostic] {}", path.display());
    }
    ensure!(
        status == StatusCode::OK,
        "exact Genesis replay with a retired reader cut returned {status}: {value}"
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(value)?;
    ensure!(
        matches!(outcome, AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Duplicate,commit:ref original,..} if original == commit)
    );
    let cuts = after["origin"]["acceptance"]["replica_authorization_cuts"]
        .as_array()
        .context("recovered cuts")?;
    ensure!(
        cuts.iter()
            .any(|cut| cut["realm_id"] == publication.realm.as_str()
                && cut["head_commit_id"] == commit.commit_id.as_str()
                && cut["head_stream_position"].as_u64() == Some(commit.stream_position)),
        "replay did not install the reader cut before returning"
    );
    ensure!(
        current_rows(&before["origin"], &publication.realm)?
            == current_rows(&after["origin"], &publication.realm)?
    );
    for role in ["governor", "origin"] {
        ensure!(
            before[role]["blobs"] == after[role]["blobs"],
            "reader recovery changed held Blob rows"
        );
        for table in ["federation_outbox", "event_federation_outbox"] {
            ensure!(
                before[role]["acceptance"][table] == after[role]["acceptance"][table],
                "reader recovery repeated {table}"
            );
        }
        for table in ["canonical_events", "stream_commits"] {
            let prior = before[role]["acceptance"][table]
                .as_array()
                .context("original ledger")?;
            let actual = after[role]["acceptance"][table]
                .as_array()
                .context("recovered ledger")?;
            ensure!(
                prior.iter().all(|row| actual.contains(row)),
                "reader recovery changed an accepted original"
            );
            if role == "governor" {
                ensure!(
                    prior == actual,
                    "reader recovery caused new governing acceptance"
                );
            }
        }
    }
    ensure!(scene.committed_and_blobs(publication).await? == (1, 2));
    let after_snapshot = verified_snapshot(scene, publication, commit).await?;
    ensure!(
        snapshot_state(&before_snapshot)? == snapshot_state(&after_snapshot)?,
        "reader recovery changed signed current"
    );
    if let Some(directory) = std::env::var_os("COTEST_ARTIFACT_DIR") {
        use std::io::Write as _;
        let path = std::path::PathBuf::from(directory).join("genesis-reader-cut-current.json");
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?
            .write_all(&serde_json::to_vec_pretty(&json!({
                "before": before_snapshot, "after": after_snapshot,
                "before_state": snapshot_state(&before_snapshot)?,
                "after_state": snapshot_state(&after_snapshot)?,
                "diagnostic_runtime_credit": 0,
            }))?)?;
    }
    println!(
        "[native-mls-reader-recovery] retired_cut=1 duplicate_original=1 current_unchanged=1 no_new_acceptance_or_fanout=1"
    );
    Ok(())
}
