//! Group-specific replica outages on an owned recipient Station.
use super::*;

pub(super) struct RemoteAdd {
    pub(super) scope: ScopeRef,
    pub(super) genesis: Event,
    pub(super) commit_event: Event,
    pub(super) claim: KeyPackagesClaimResponseBody,
    pub(super) welcome: MlsWelcomeDelivery,
    pub(super) identity: arkret::ArkretMlsIdentity,
}

pub(super) async fn admit(
    alice: &Member,
    carol: &Member,
    x: &ArkretServer,
    y: &ArkretServer,
    label: &str,
    seed: u8,
) -> Result<RemoteAdd> {
    let realm = create_realm_with_join_rule(&alice.client, label, "invite", &[x, y]).await?;
    join_through_invite(
        alice,
        x,
        carol,
        &realm,
        &format!("ak:request:{}", fresh_uuid_v7()),
        char::from(seed),
    )
    .await?;
    let realm_id = RealmId::new(realm.clone())?;
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut alice_group = alice
        .mls_identity()?
        .create_group_with_governance_binding(&scope, &genesis_binding)?;
    let creator_leaf_authority = genesis_creator_leaf_authority(&mut alice_group, alice)?;
    let (group_info, tree) = alice_group.public_group_state_bytes()?;
    let group_info_ref = upload_public_blob(&alice.client, &realm_id, &group_info).await?;
    let tree_ref = upload_public_blob(&alice.client, &realm_id, &tree).await?;
    let genesis = alice
        .client
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            canonical(json!({
                "cipher_suite": ACTIVE_SUITE,
                "group_info_ref": group_info_ref,
                "ratchet_tree_ref": tree_ref,
                "governance_binding": genesis_binding,
                "creator_leaf_authority": creator_leaf_authority,
                "created_at": arkret_canonical::format_timestamp_canonical(Utc::now()),
            }))?,
        )
        .await?;
    let genesis_commit =
        submit_and_expect_commit(&alice.client, &alice.account, ALICE_DEVICE, &genesis).await?;
    ensure_commit_signed_by(&genesis_commit, x)?;
    let identity = publish_one(carol).await?;
    let (claim, ..) = claim_for(alice, x, y, carol, &scope, seed).await?;
    ensure!(claim.claims.len() == 1 && claim.claims[0].actor_id == carol.actor);
    let binding =
        MlsGovernanceBindingPayload::new(scope.clone(), Some(genesis.event_id.clone()), 0, 1, 0)?;
    let add = alice_group.add_member_with_governance_binding(
        &claimed_keypackage_record(&claim.claims[0], carol)?,
        &binding,
    )?;
    let payload = crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
        &alice.client,
        &alice_group,
        genesis.event_id.clone(),
        0,
        &add.commit,
        binding,
    )
    .await?;
    let commit_event = alice
        .client
        .author_event(
            &realm,
            EventKind::MlsCommit.as_str(),
            canonical(serde_json::to_value(&payload)?)?,
        )
        .await?;
    let welcome = signed_welcome(alice, &commit_event, carol, &add.welcome)?;
    let commit = submit_mls_commit(alice, &commit_event, std::slice::from_ref(&welcome)).await?;
    ensure_commit_signed_by(&commit, x)?;
    Ok(RemoteAdd {
        scope,
        genesis,
        commit_event,
        claim,
        welcome,
        identity,
    })
}

/// Only the derived link on this run's recipient database is interrupted.
/// Both signed originals and the immutable remote Add stay installed.
pub(super) struct InterruptedJoin {
    database: String,
    realm: String,
    member: String,
    position: i64,
}

impl InterruptedJoin {
    pub(super) async fn interrupt(
        home: &ArkretServer,
        welcome: &MlsWelcomeDelivery,
    ) -> Result<Self> {
        let database = home
            .owned_database_url()
            .context("owned recipient database")?
            .to_owned();
        let realm = welcome.realm_id.to_string();
        let member = welcome.recipient_actor_id.to_string();
        tokio::task::spawn_blocking(move || {
            let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
            let row = db.query_one("UPDATE member_state_current_states SET current_stream_position=current_stream_position+1 WHERE realm_id=$1 AND member_id=$2 RETURNING current_stream_position-1", &[&realm, &member])?;
            Ok(Self { database, realm, member, position: row.get(0) })
        }).await?
    }

    pub(super) async fn restore(self) -> Result<()> {
        tokio::task::spawn_blocking(move || {
            let mut db = postgres::Client::connect(&self.database, postgres::NoTls)?;
            ensure!(db.execute("UPDATE member_state_current_states SET current_stream_position=$3 WHERE realm_id=$1 AND member_id=$2 AND current_stream_position=$4", &[&self.realm, &self.member, &self.position, &(self.position+1)])? == 1, "recipient join changed during the scoped outage");
            Ok(())
        }).await?
    }
}
