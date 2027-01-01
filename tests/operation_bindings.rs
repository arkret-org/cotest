//! Route and body boundaries for operations with similar peers or request shapes.
use arkret_wire::ServiceOperationId;

fn binding(id: &str, method: &str, path: &str, request: Option<&str>, response: &str) {
    let op = ServiceOperationId::from_wire(id).expect("registered selector");
    let descriptor = op.descriptor();
    assert_eq!(op.as_str(), id);
    assert!(op.matches_http_request(method, path));
    assert!(!op.matches_http_request("DELETE", path));
    assert!(!op.matches_http_request(method, &format!("{path}/extra")));
    assert_eq!(descriptor.request_schema_ref, request);
    assert_eq!(descriptor.response_schema_ref, Some(response));
    assert_eq!(
        ServiceOperationId::ALL
            .iter()
            .filter(|op| op.matches_http_request(method, path))
            .count(),
        1
    );
}

#[test]
fn invite_locator_listing_and_issuance_share_a_path_but_not_a_body() {
    let path = "/_arkret/self/invite-locators";
    binding(
        "ak.self.invite_locator.read.list.v1",
        "GET",
        path,
        None,
        "schemas/principal-locator.schema.json#/$defs/invite_locator_list_response_body",
    );
    binding(
        "ak.self.invite_locator.command.issue.v1",
        "POST",
        path,
        Some("schemas/principal-locator.schema.json#/$defs/invite_locator_issue_request_body"),
        "schemas/principal-locator.schema.json#/$defs/invite_locator_issue_response_body",
    );
    assert!(!ServiceOperationId::SelfInviteLocatorReadListV1.matches_http_request("POST", path));
    assert!(!ServiceOperationId::SelfInviteLocatorCommandIssueV1.matches_http_request("GET", path));
}

#[test]
fn directory_and_ghost_reads_require_their_own_resource() {
    binding(
        "ak.edge.applet.ghost.read.resolve.v1",
        "GET",
        "/_arkret/edge/applets/ghosts/resolve",
        None,
        "schemas/applet-edge-operations.schema.json#/$defs/applet_ghost_lookup_response_body",
    );
    binding(
        "ak.open.service.resolution.resource.get.v1",
        "GET",
        "/_arkret/open/services/ak:did_core:web:example.com/resolution",
        None,
        "schemas/identity-resolution.schema.json#/$defs/authenticated_service_resolution",
    );
}

#[test]
fn invite_policy_get_and_replace_are_not_interchangeable() {
    let path = "/_arkret/self/invite-receive-policy";
    let policy = "schemas/invite-receive-policy.schema.json";
    binding(
        "ak.self.invite_receive_policy.resource.get.v1",
        "GET",
        path,
        None,
        policy,
    );
    binding(
        "ak.self.invite_receive_policy.resource.replace.v1",
        "PUT",
        path,
        Some(policy),
        "schemas/invite-receive-policy.schema.json#/$defs/replace_response_body",
    );
}

#[test]
fn endpoint_reconfirmation_phases_use_distinct_inputs() {
    let response =
        "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body";
    binding(
        "ak.self.endpoint_reconfirmation.command.register.v1",
        "POST",
        "/_arkret/self/endpoint-reconfirmations/register",
        Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_register_request_body",
        ),
        response,
    );
    binding(
        "ak.gate.station.endpoint_reconfirmation.command.exchange.v1",
        "POST",
        "/_arkret/gate/station/endpoint-reconfirmations/exchange",
        Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_exchange_request_body",
        ),
        response,
    );
    binding(
        "ak.gate.account.device_revoke_approval.command.issue.v1",
        "POST",
        "/_arkret/gate/account/device-revoke-approvals",
        Some("schemas/security-transaction.schema.json#/$defs/device_revoke_approval_request_body"),
        "schemas/security-transaction.schema.json#/$defs/device_revoke_approval",
    );
}

#[test]
fn mls_resolve_and_reconcile_bind_the_expected_audience() {
    binding(
        "ak.self.mls.first_leaf.command.reconcile.v1",
        "POST",
        "/_arkret/self/mls/first-leaves/reconcile",
        Some("schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf_request_body"),
        "schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf",
    );
    binding(
        "ak.peer.mls.first_leaf.command.reconcile.v1",
        "POST",
        "/_arkret/peer/mls/first-leaves/reconcile",
        Some("schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf_request_body"),
        "schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf",
    );
    binding(
        "ak.peer.mls.removal_target.read.resolve.v1",
        "POST",
        "/_arkret/peer/mls/removal-targets/resolve",
        Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_request_body",
        ),
        "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_response_body",
    );
    binding(
        "ak.self.mls.recovery_scope.command.reconcile.v1",
        "POST",
        "/_arkret/self/mls/recovery-scopes/reconcile",
        Some("schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_request_body"),
        "schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body",
    );
}

#[test]
fn applet_lookup_responses_obey_their_own_existence_and_metadata_rules() -> anyhow::Result<()> {
    use arkret_models_applet::applet_models::{AppletProtocolMetadata, AppletRealmView};
    use cotest::scenarios::native_operation_contracts::validate_operation_response;
    use serde_json::json;

    let protocol = ServiceOperationId::EdgeAppletProtocolResourceGetV1;
    let metadata = json!({"protocol":"slack","display_name":"Slack",
        "field_definitions":{"channel":{"value_kind":"string"}}});
    let typed: AppletProtocolMetadata = serde_json::from_value(metadata.clone())?;
    validate_operation_response(protocol, &typed)?;
    let mut empty = metadata;
    empty["field_definitions"] = json!({});
    assert!(validate_operation_response(protocol, &empty).is_err());

    let realm = ServiceOperationId::EdgeAppletRealmReadResolveV1;
    let location = ServiceOperationId::EdgeAppletThirdPartyLocationReadResolveV1;
    let mut hit =
        json!({"exists":true,"realm_id":"ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg"});
    let view: AppletRealmView = serde_json::from_value(hit.clone())?;
    validate_operation_response(realm, &view)?;
    assert!(validate_operation_response(location, &view).is_err());
    hit["external_ref"] =
        json!({"protocol":"slack","external_id":"channel","external_instance_id":"team"});
    let located: AppletRealmView = serde_json::from_value(hit.clone())?;
    validate_operation_response(location, &located)?;
    hit["exists"] = json!(false);
    for operation in [realm, location] {
        validate_operation_response(operation, &json!({"exists":false}))?;
        assert!(validate_operation_response(operation, &hit).is_err());
    }
    Ok(())
}
