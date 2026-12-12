//! Stop only the peer leg that distinguishes a missing opening from a pending opening.
use super::*;

const BOOTSTRAP: &str = "/_arkret/peer/realm-joins/bootstrap";
const EVENTS: &str = "/_arkret/peer/events";

pub(super) async fn run(
    g: &mut ActualAgentDeployment,
    h: &mut ActualAgentDeployment,
    c: &ActualAgentDeployment,
) -> Result<()> {
    let governor_relay = g.station.install_scan_gap_relay().await?;
    let home_relay = h.station.install_scan_gap_relay().await?;
    let owner = Member::from_client(g.controller.clone(), g.account.clone())?;
    let applicant = Member::from_client(h.controller.clone(), h.account.clone())?;
    for pending in [false, true] {
        let name = if pending {
            "terminal-pending"
        } else {
            "terminal-before-opening"
        };
        let (realm, _) = create_visible(g, &[c, h], name).await?;
        let observer_join = join(c, g, &realm).await?;
        human::wait_for_committed(&c.controller, &observer_join.event_ref).await?;
        owner
            .client
            .submit_event(
                realm.as_str(),
                "ak.realm.join_rule",
                json!({"value":"knock"}),
            )
            .await?;
        super::intake::knock(&applicant, &g.station, &realm).await?;
        governor_relay
            .control()
            .set_path_unavailable(BOOTSTRAP, true);
        home_relay.control().set_path_unavailable(EVENTS, !pending);
        let membership = human::membership_payload(
            realm.as_str(),
            applicant.account.clone(),
            MembershipPayloadState::Join,
            "Approve knock",
        )?;
        let opening = owner
            .client
            .author_event(realm.as_str(), EventKind::MemberState.as_str(), membership)
            .await?;
        let j = human::submit_and_expect_commit(
            &owner.client,
            &owner.account,
            owner.device.as_str(),
            &opening,
        )
        .await?;
        if pending {
            crate::harness::eventually("pending hosted opening",std::time::Duration::from_secs(60),std::time::Duration::from_millis(200),|| {
                let id = j.commit_id.to_string();
                let db = h.station.owned_database_url();
                async move {
                    let exists: bool = query(db.context("H database")?,move |db| Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM replica_stream_anchors WHERE join_commit_id=$1 AND anchor_commit_id IS NULL)",&[&id])?.get(0))).await?;
                    ensure!(exists);
                    Ok(())
                }
            }).await?;
        }
        let leave = applicant
            .client
            .author_event(
                realm.as_str(),
                EventKind::MemberState.as_str(),
                human::membership_payload(
                    realm.as_str(),
                    applicant.account.clone(),
                    MembershipPayloadState::Leave,
                    "Withdraw",
                )?,
            )
            .await?;
        let l = human::submit_and_expect_commit(
            &applicant.client,
            &applicant.account,
            applicant.device.as_str(),
            &leave,
        )
        .await?;
        home_relay.control().set_path_unavailable(EVENTS, false);
        let gdb = g.station.owned_database_url().context("G database")?;
        let hdb = h.station.owned_database_url().context("H database")?;
        crate::harness::eventually("exact private custody and discharged peer intent",std::time::Duration::from_secs(90),std::time::Duration::from_millis(250),|| {
            let l = l.clone();
            let j = j.clone();
            let h_id = h.station.service_id().to_string();
            let event = leave.clone();
            async move {
                let id = l.commit_id.to_string();
                let delivered: bool = query(gdb,move |db| Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM federation_outbox WHERE peer_id=$1 AND state='delivered' AND payload_json::jsonb->'replications'->0->'source_commit'->>'commit_id'=$2)",&[&h_id,&id])?.get(0))).await?;
                ensure!(delivered);
                let shape: (i64,i64,i64) = query(hdb,move |db| {
                    let row=db.query_one("SELECT (SELECT count(*) FROM own_membership_terminal_originals WHERE commit_id=$1 AND event_json=$2 AND commit_json=$3 AND producer_signer_fact IS NOT NULL AND retired_join_commit_id IS NOT DISTINCT FROM $4::text), (SELECT count(*) FROM stream_commits WHERE commit_id=$1), (SELECT count(*) FROM replica_stream_anchors WHERE realm_id=$5)",
                    &[&l.commit_id.as_str(),&json!(event),&json!(l),&pending.then(||j.commit_id.to_string()),&l.require_realm_id().expect("Realm commit").clone().as_str()])?;
                    Ok((row.get(0),row.get(1),row.get(2)))
                }).await?;
                ensure!(shape==(1,0,0),"unexpected private, canonical or anchor counts: {shape:?}");
                Ok(())
            }
        }).await?;
        governor_relay
            .control()
            .set_path_unavailable(BOOTSTRAP, false);
        let observed = human::wait_for_committed(&c.controller, &leave.event_id).await?;
        human::ensure_same_commit(&l, &observed)?;
        h.station.restart_external_process().await?;
        let repeated = human::submit_and_expect_commit(
            &applicant.client,
            &applicant.account,
            applicant.device.as_str(),
            &leave,
        )
        .await?;
        ensure!(repeated == l);
        let realm_id = realm.to_string();
        let commit_id = l.commit_id.to_string();
        let retained: bool = query(h.station.owned_database_url().context("restarted H database")?, move |db| {
            Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM own_membership_terminal_originals WHERE commit_id=$1)
                AND NOT EXISTS(SELECT 1 FROM replica_stream_anchors WHERE realm_id=$2)
                AND NOT EXISTS(SELECT 1 FROM stream_commits WHERE commit_id=$1)", &[&commit_id, &realm_id])?.get(0))
        }).await?;
        ensure!(
            retained,
            "restarting H changed private custody or opened the old generation"
        );
        eprintln!(
            "{name}: exact peer original durable, ordinary observer installed leave, no home timeline or pending anchor"
        );
    }
    Ok(())
}
