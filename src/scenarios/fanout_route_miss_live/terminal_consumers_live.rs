//! Shared governing cut, terminal child writes and durable live navigation.

use super::terminal_restart_live::{
    ensure_ordinary_refusal_rows, hold_outbox_progress, qualified_ordinary_candidate,
    release_outbox_progress, tombstone,
};
use super::*;
use crate::harness::CanonicalJsonBody;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;

fn terminal_lists(
    client: &crate::harness::TestActorClient,
    realm: &str,
) -> [(&'static str, reqwest::RequestBuilder); 2] {
    [
        (
            "spaces",
            client.get(&format!(
                "/_arkret/self/realms/{realm}/spaces?include_terminal=true"
            )),
        ),
        (
            "strands",
            client.get(&format!(
                "/_arkret/self/realms/{realm}/strands?include_terminal=true"
            )),
        ),
    ]
}

pub async fn run() -> Result<()> {
    let Some(mut fixture) = current_origin_fixture("terminal-child-consumers").await? else {
        return Ok(());
    };
    qualified_ordinary_candidate(&fixture).await?;
    let source = fixture._governance_database.connect_url.clone();
    let receiver = fixture._member_database.connect_url.clone();
    let actor = ActorId::account(fixture.alice_account.clone());
    let mut spaces = Vec::new();
    for kind in ["board", "list"] {
        let mut event = fixture.alice.author_event(&fixture.realm, EventKind::SpaceCreate.as_str(),
            json!({"object":{"schema":"ak.schema.space.v1","realm_id":fixture.realm,
                "kind":kind,"title":kind,"created_by":actor,"created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())}})).await?;
        event.payload.get_mut("object").context("Space object")?["created_at"] = json!(
            arkret_canonical::format_timestamp_canonical(event.created_at)
        );
        crate::harness::refresh_typed_event_proof(&mut event)?;
        submit_and_expect_commit(&fixture.alice, &fixture.alice_account, ALICE_DEVICE, &event)
            .await?;
        spaces.push(arkret_wire::SpaceId::from_event_id(&event.event_id));
    }
    let parent = fixture.alice.author_event(&fixture.realm, EventKind::SpaceParent.as_str(),
        json!({"space_id":spaces[1],"parent_space_id":spaces[0],"expected_parent_space_id":null})).await?;
    submit_and_expect_commit(
        &fixture.alice,
        &fixture.alice_account,
        ALICE_DEVICE,
        &parent,
    )
    .await?;
    let strand = fixture.alice.default_strand_id(&fixture.realm)?;
    let placement = fixture.alice.author_event(&fixture.realm, EventKind::StrandMove.as_str(),
        json!({"board_space_id":spaces[0],"strand_id":strand,"target_space_id":spaces[1],"rank":"a"})).await?;
    submit_and_expect_commit(
        &fixture.alice,
        &fixture.alice_account,
        ALICE_DEVICE,
        &placement,
    )
    .await?;
    let canonical = acceptance_rows(&source).await?;
    let (_, terminal) = tombstone(&fixture).await?;
    super::frozen_authority_live::settled(&source, &terminal, "delivered").await?;
    let source_outbox = hold_outbox_progress(&source).await?;
    let receiver_outbox = hold_outbox_progress(&receiver).await?;
    for (client, rows) in [(&fixture.alice, &source), (&fixture.bob, &receiver)] {
        for (suffix, request) in terminal_lists(client, &fixture.realm) {
            let result: Value = request.send().await?.error_for_status()?.json().await?;
            ensure!(
                result[suffix]
                    .as_array()
                    .context("navigation list")?
                    .is_empty()
            );
        }
        let event = client
            .author_event(
                &fixture.realm,
                EventKind::MessageCreate.as_str(),
                message_create_text_payload(&strand, "post terminal ordinary writer")?,
            )
            .await?;
        let before = acceptance_rows(rows).await?;
        let response = client
            .post("/_arkret/self/events")
            .canonical_json(&EventAdmissionSubmission::new(event))?
            .send()
            .await?;
        ensure!(response.status() == StatusCode::CONFLICT);
        let problem: arkret_wire::Problem = response.json().await?;
        ensure!(problem.problem_type.ends_with("failed_precondition"));
        ensure_ordinary_refusal_rows(&before, acceptance_rows(rows).await?, client)?;
    }
    release_outbox_progress(receiver_outbox).await?;
    release_outbox_progress(source_outbox).await?;
    let after = acceptance_rows(&source).await?;
    for table in [
        "space_current_states",
        "space_parent_current_states",
        "strand_position_current_states",
    ] {
        ensure!(
            canonical[table] == after[table],
            "terminal rewrote canonical child {table}"
        );
    }
    fixture
        .group
        .server_mut(0)
        .restart_external_process()
        .await?;
    for (suffix, request) in terminal_lists(&fixture.alice, &fixture.realm) {
        let response: Value = request.send().await?.error_for_status()?.json().await?;
        ensure!(
            response[suffix]
                .as_array()
                .context("navigation after restart")?
                .is_empty()
        );
    }
    println!(
        "[terminal-consumers] actual_space_placement=1 canonical_children_unchanged=1 cold_restart_navigation_closed=1 ordinary_self_peer_denied=2"
    );
    Ok(())
}
