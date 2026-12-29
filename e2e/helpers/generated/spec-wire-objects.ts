// GENERATED FILE — DO NOT EDIT BY HAND.
//
// Source: arkret/spec/v1/artifacts/schemas/*.json
// Producer: e2e/scripts/generate-wire-types.mjs
//
// Regenerate with `npm run gen:wire-types`; `npm run check:wire-types` fails
// when this file no longer matches the spec artifacts. Annotate hand-built wire
// literals with these types so an unregistered member is a `tsc` error rather
// than a live-server rejection.

/** `keypackage-operations.schema.json#/$defs/keypackages_claim_request_body` — closed object schema. */
export type KeyPackagesClaimRequestBody = {
  "claim_request_token": string;
  "target_account_id"?: {
    "principal_id": string;
    "station_id": string;
  };
  "target_actor_id"?: {
    "kind": "realm";
    [key: string]: unknown;
  };
  "requester_account_id"?: {
    "principal_id": string;
    "station_id": string;
  };
  "requester_actor_id"?: {
    "kind": "realm";
    [key: string]: unknown;
  };
  "intended_scope": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "call";
    "parent_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "call_id": string;
  };
  "mls_group_id": string;
  "target_membership_commit_id"?: string;
  "claim_kind": "realm_membership" | "direct_conversation" | "call_participation";
  "required_capabilities": string[];
  "expires_at": string;
  "target_device_ids"?: string[];
  "target_keypackage_ref"?: string;
  "target_agent_account_id"?: {
    "principal_id": string;
    "station_id": string;
  };
  "target_agent_verification_method"?: string;
  "target_agent_key_authorize_event_id"?: string;
  "timeout_ms"?: number;
  "strand_id"?: string;
  "pair_key"?: string;
  "last_resort_allowed"?: boolean;
  "service_binding": {
    "source_id": string;
    "destination_id": string;
  };
  "requester_authorization": {
    "kind": "device";
    "verification_method": string;
    "requester_device_id": string;
    "device_authorize_event_id": string;
    "signed_at": string;
    "signature": {
      "verification_method": string;
      "signature": string;
    };
  } | {
    "kind": "agent";
    "verification_method": string;
    "agent_key_authorize_event_id": string;
    "signed_at": string;
    "signature": {
      "verification_method": string;
      "signature": string;
    };
  } | {
    "kind": "realm_device";
    "verification_method": string;
    "requester_device_id": string;
    "device_authorize_event_id": string;
    "signed_at": string;
    "signature": {
      "verification_method": string;
      "signature": string;
    };
  };
  "leaf_allocation"?: unknown;
  "sidecar_device_allocation"?: {
    "device_generation": number;
    "device_authorize_event_id": string;
    "genesis_event_id": string;
    "base_group_state_event_id": string;
    "epoch": string;
    "permission_commit_id"?: string;
  };
};

/** `keypackage-operations.schema.json#/$defs/recipient_mls_durable_receipt` — closed object schema. */
export type RecipientMlsDurableReceipt = {
  "domain": "ak.mls.recipient_durable_receipt.v1";
  "claim_id": string;
  "claim_request_token": string;
  "keypackage_ref": string;
  "recipient_actor_id": {
    "kind": "account";
    [key: string]: unknown;
  } | {
    "kind": "realm";
    [key: string]: unknown;
  };
  "recipient_endpoint": {
    "kind": "device";
    "device_id": string;
  } | {
    "kind": "agent_runtime";
    "verification_method": string;
  };
  "authorization_event_id": string;
  "recipient_id": string;
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "call";
    "parent_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "call_id": string;
  };
  "mls_epoch": string;
  "welcome_delivery_id": string;
  "welcome_digest": string;
  "durable_at": string;
  "signature": {
    "verification_method": string;
    "signature": string;
  };
};

/** `keypackage-operations.schema.json#/$defs/keypackages_upload_response_body` — closed object schema. */
export type KeyPackagesUploadResponseBody = {
  "accepted_count": number;
  "keypackage_refs"?: string[];
};

/** `applet-package.schema.json` — closed object schema. */
export type AppletPackage = {
  "schema": "ak.schema.applet_package.v1";
  "package_handle": string;
  "applet_id": string;
  "service_id": string;
  "controller_principal_id": string;
  "base_url": string;
  "claimed_profiles": string[];
  "protocols": string[];
  "namespaces": {
    "realms": Array<{
      "exclusive": boolean;
      "pattern": string;
    }>;
    "handles": Array<{
      "exclusive": boolean;
      "pattern": string;
    }>;
  };
  "requested_scopes": string[];
  "endpoint_policy": {
    "endpoints": Array<{
      "method": "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
      "path": string;
      "authentication_kind"?: "none" | "webhook_signature" | "bearer" | "mtls";
      "description"?: string;
    }>;
  };
  "webhook_signature_policy": {
    "key_ref": string;
    "accepted_signature_algorithms": Array<"ed25519" | "ecdsa-p256-sha256">;
    "signature_header"?: string;
    "kind": "http_message_signature";
  };
  "events_subscribed": boolean;
  "signals_subscribed": boolean;
  "rate_limited": boolean;
  "limits": {
    "max_transaction_event_count"?: number;
    "max_payload_bytes"?: number;
    "max_transaction_count_per_minute"?: number;
  };
  "ghost_policy": {
    "enabled": boolean;
    "accountability_template"?: string;
  };
  "delegation_policy": {
    "enabled": boolean;
  };
  "e2ee_policy": {
    "enabled": boolean;
    "mls_join_requested"?: boolean;
  };
  "widget"?: {
    "schema": "ak.schema.applet_widget_declaration.v1";
    "widget_origin": string;
    "csp": string;
    "token_scope": {
      "actions": string[];
      "resources": Array<{
        "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
        "realm_id"?: string;
        "space_id"?: string;
        "object_kind"?: string;
        "object_ref"?: string;
        "strand_id"?: string;
        "message_id"?: string;
        "relation_kind"?: string;
        "relation_id"?: string;
        "event_id"?: string;
        "actor_id"?: {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "schema_ref"?: string;
        "policy_id"?: string;
        "invite_id"?: string;
        "blob_ref"?: string;
        "realm_ghost_id"?: {
          "realm_id": string;
          "ghost_id": string;
        };
      }>;
      "realm_ids"?: string[];
      "expires_at": string;
      "max_ttl_ms"?: number;
    };
    "consent_required": boolean;
  };
  "command_catalog"?: {
    "commands": Array<{
      "command_key": string;
      "title": string;
      "description"?: string;
      "contexts": Array<"composer" | "message" | "strand">;
      "binding": {
        "kind": "bot_message";
      } | {
        "kind": "widget";
        "external_disclosure_required": boolean;
      };
      "parameters"?: Array<{
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "string";
        "parameter_required": boolean;
        "max_code_point_count": number;
        "default_value"?: string;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "integer";
        "parameter_required": boolean;
        "min_value": number;
        "max_value": number;
        "default_value"?: number;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "boolean";
        "parameter_required": boolean;
        "default_value"?: boolean;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "enum";
        "parameter_required": boolean;
        "options": Array<{
          "option_key": string;
          "title": string;
        }>;
        "default_value"?: string;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "string_list";
        "parameter_required": boolean;
        "max_item_count": number;
        "max_code_point_count": number;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "actor_ref";
        "parameter_required": boolean;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "strand_ref";
        "parameter_required": boolean;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "context_strand_ref";
        "parameter_required": true;
      } | {
        "parameter_key": string;
        "title": string;
        "description"?: string;
        "parameter_kind": "context_message_ref";
        "parameter_required": true;
      }>;
    }>;
  };
  "package_digest": string;
  "registration_epoch": string;
  "expires_at"?: string;
  "created_at": string;
  "proof": {
    "verification_method": string;
    "created_at": string;
    "domain"?: string;
    "audience"?: string | string[];
    "signature": string;
  };
};

/** `applet-install-operations.schema.json#/$defs/applet_install_request_body` — closed object schema. */
export type AppletInstallRequestBody = {
  "applet_package": {
    "schema": "ak.schema.applet_package.v1";
    "package_handle": string;
    "applet_id": string;
    "service_id": string;
    "controller_principal_id": string;
    "base_url": string;
    "claimed_profiles": string[];
    "protocols": string[];
    "namespaces": {
      "realms": Array<{
        "exclusive": boolean;
        "pattern": string;
      }>;
      "handles": Array<{
        "exclusive": boolean;
        "pattern": string;
      }>;
    };
    "requested_scopes": string[];
    "endpoint_policy": {
      "endpoints": Array<{
        "method": "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
        "path": string;
        "authentication_kind"?: "none" | "webhook_signature" | "bearer" | "mtls";
        "description"?: string;
      }>;
    };
    "webhook_signature_policy": {
      "key_ref": string;
      "accepted_signature_algorithms": Array<"ed25519" | "ecdsa-p256-sha256">;
      "signature_header"?: string;
      "kind": "http_message_signature";
    };
    "events_subscribed": boolean;
    "signals_subscribed": boolean;
    "rate_limited": boolean;
    "limits": {
      "max_transaction_event_count"?: number;
      "max_payload_bytes"?: number;
      "max_transaction_count_per_minute"?: number;
    };
    "ghost_policy": {
      "enabled": boolean;
      "accountability_template"?: string;
    };
    "delegation_policy": {
      "enabled": boolean;
    };
    "e2ee_policy": {
      "enabled": boolean;
      "mls_join_requested"?: boolean;
    };
    "widget"?: {
      "schema": "ak.schema.applet_widget_declaration.v1";
      "widget_origin": string;
      "csp": string;
      "token_scope": {
        "actions": string[];
        "resources": Array<{
          "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
          "realm_id"?: string;
          "space_id"?: string;
          "object_kind"?: string;
          "object_ref"?: string;
          "strand_id"?: string;
          "message_id"?: string;
          "relation_kind"?: string;
          "relation_id"?: string;
          "event_id"?: string;
          "actor_id"?: {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "schema_ref"?: string;
          "policy_id"?: string;
          "invite_id"?: string;
          "blob_ref"?: string;
          "realm_ghost_id"?: {
            "realm_id": string;
            "ghost_id": string;
          };
        }>;
        "realm_ids"?: string[];
        "expires_at": string;
        "max_ttl_ms"?: number;
      };
      "consent_required": boolean;
    };
    "command_catalog"?: {
      "commands": Array<{
        "command_key": string;
        "title": string;
        "description"?: string;
        "contexts": Array<"composer" | "message" | "strand">;
        "binding": {
          "kind": "bot_message";
        } | {
          "kind": "widget";
          "external_disclosure_required": boolean;
        };
        "parameters"?: Array<{
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "string";
          "parameter_required": boolean;
          "max_code_point_count": number;
          "default_value"?: string;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "integer";
          "parameter_required": boolean;
          "min_value": number;
          "max_value": number;
          "default_value"?: number;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "boolean";
          "parameter_required": boolean;
          "default_value"?: boolean;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "enum";
          "parameter_required": boolean;
          "options": Array<{
            "option_key": string;
            "title": string;
          }>;
          "default_value"?: string;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "string_list";
          "parameter_required": boolean;
          "max_item_count": number;
          "max_code_point_count": number;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "actor_ref";
          "parameter_required": boolean;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "strand_ref";
          "parameter_required": boolean;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "context_strand_ref";
          "parameter_required": true;
        } | {
          "parameter_key": string;
          "title": string;
          "description"?: string;
          "parameter_kind": "context_message_ref";
          "parameter_required": true;
        }>;
      }>;
    };
    "package_digest": string;
    "registration_epoch": string;
    "expires_at"?: string;
    "created_at": string;
    "proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "signature": string;
    };
  };
  "authoring_request_basis": {
    "schema": "ak.schema.applet_install_authoring_request_basis.v1";
    "target_station_id": string;
    "install_actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "applet_id": string;
    "service_id": string;
    "package_digest": string;
    "effective_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "approval_request": {
      "approve_actions": string[];
      "ghost_actor_mode": "disallowed" | "controller_approved" | "policy_declared";
      "delegated_native_actors_allowed": boolean;
      "e2ee_join_allowed": boolean;
      "widget_allowed": boolean;
    };
    "actor_policy"?: {
      "ghost_actor_mode"?: "disallowed" | "controller_approved" | "policy_declared";
    };
    "e2ee_policy"?: {
      "mls_join_allowed"?: boolean;
    };
    "widget_policy"?: {
      "widget_allowed"?: boolean;
    };
    "registration_event": {
      "event_id": string;
      "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "call_id": string;
      };
      "actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "executed_by"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
      "applet_id"?: string;
      "external_ref"?: {
        "schema"?: string;
        "protocol"?: string;
        "external_instance_id"?: string;
        "external_location_id"?: string;
        "external_event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
      };
      "created_at": string;
      "semantic_refs"?: Array<{
        "id": string;
        "role": "authorized_by";
        "critical": boolean;
      } | {
        "id": string;
        "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
        "critical": boolean;
      }>;
      "payload": Record<string, unknown>;
      "producer_proof": {
        "verification_method": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "signature": string;
      };
    } & {
      "kind": "ak.applet.registration";
      "payload": {
        "manifest": {
          "registration_epoch_evidence": {
            "did": string;
            "document_digest": string;
            "method_version_evidence": {
              "method": "did:webvh" | "did:key";
              "unversioned_refetch_performed": false;
              [key: string]: unknown;
            } | {
              "method": "did:webvh";
              "unversioned_refetch_performed": false;
              [key: string]: unknown;
            };
            "accepted_signing_keys": Array<{
              "key_ref": string;
              "public_key_digest": string;
            }>;
          };
          [key: string]: unknown;
        };
        [key: string]: unknown;
      };
      [key: string]: unknown;
    };
    "capability_grant_events": Array<{
      "event_id": string;
      "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "call_id": string;
      };
      "actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "executed_by"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
      "applet_id"?: string;
      "external_ref"?: {
        "schema"?: string;
        "protocol"?: string;
        "external_instance_id"?: string;
        "external_location_id"?: string;
        "external_event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
      };
      "created_at": string;
      "semantic_refs"?: Array<{
        "id": string;
        "role": "authorized_by";
        "critical": boolean;
      } | {
        "id": string;
        "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
        "critical": boolean;
      }>;
      "payload": Record<string, unknown>;
      "producer_proof": {
        "verification_method": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "signature": string;
      };
    } & {
      "kind": "ak.capability.grant";
      "scope_ref"?: {
        "kind": "realm";
        "realm_id": string;
      };
      [key: string]: unknown;
    }>;
  };
  "plan_digest": string;
};

/** `applet-install-operations.schema.json#/$defs/applet_install_response_body` — closed object schema. */
export type AppletInstallResponseBody = {
  "install_handle": string;
  "applet_id": string;
  "service_id": string;
  "registration_event_id": string;
  "registration_epoch": string;
  "capability_grant_ids": string[];
  "effective_status": "installed";
};

/** `applet-install-operations.schema.json#/$defs/applet_revoke_plan` — closed object schema. */
export type AppletRevokePlan = {
  "applet_id": string;
  "service_id": string;
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "registration_epoch": string;
  "reason_code": string;
  "revoke_mode": "revoke_all" | "revoke_runtime_only" | "revoke_widget_only";
  "capability_revocations": Array<{
    "event_kind": "ak.capability.revoke";
    "grant_id": string;
    "expected_commit_id": string;
    "registration_epoch": string;
    "reason_code": string;
  }>;
  "membership_removals": Array<{
    "event_kind": "ak.member.state";
    "member_actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "membership": "leave";
    "reason_code": string;
  }>;
  "widget_token_refs": string[];
  "registration_event_id": string;
  "planned_fence_refs": Array<{
    "registration_event_id": string;
    "fence_scope": "runtime" | "widget";
  }>;
};

/** `applet-install-operations.schema.json#/$defs/applet_revoke_response_body` — closed object schema. */
export type AppletRevokeResponseBody = {
  "revoke_plan_digest": string;
  "effective_stream_head": {
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
    "commit_id": string;
  };
  "capability_revoke_commit_refs": Array<{
    "event_id": string;
    "commit_id": string;
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
  }>;
  "membership_state_commit_refs": Array<{
    "event_id": string;
    "commit_id": string;
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
  }>;
  "applied_fence_refs": Array<{
    "registration_event_id": string;
    "fence_scope": "runtime" | "widget";
  }>;
  "revoked_widget_token_ids": string[];
};

/** `event-payload.schema.json#/$defs/mimi_room_binding_payload` — closed object schema. */
export type MimiRoomBindingPayload = {
  "profile": "ak.profile.mimi_interop.v1";
  "mimi_room_uri": string;
  "binding_scope": {
    "realm_id": string;
    "strand_id": string;
  };
  "hub_provider_id": string;
  "local_provider_role": "hub" | "follower" | "observer";
  "follower_provider_ids"?: string[];
  "mls_group_id"?: string;
  "content_profile"?: "application/mimi-content" | "text/plain;charset=utf-8" | "text/markdown;variant=GFM-MIMI" | "application/vnd.arkret.content+json";
  "policy_revision"?: number;
  "status": "proposed" | "accepted" | "revoked" | "migrating";
  "migration_outcome"?: "completed" | "rolled_back";
  "migration_proof"?: {
    "previous_accepted_event_id": string;
    "previous_accepted_commit_id": string;
    "migrating_event_id": string;
    "migrating_commit_id": string;
  };
  "created_at"?: string;
};

/** `applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_request_body` — closed object schema. */
export type AppletConfigurationExecutionRequestBody = {
  "command": "configure" | "cancel" | "recover";
  "intent": {
    "request_id": string;
    "applet_id": string;
    "service_id": string;
    "governance_station_id": string;
    "governance_generation": string;
    "effective_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "registration_ref": {
      "event_id": string;
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
    };
    "registration_epoch": string;
    "originating_actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "selection": {
      "kind": "new_bot";
      "display_name"?: string;
    } | {
      "kind": "existing_realm_actor";
      "actor_id": {
        "kind": "realm";
        [key: string]: unknown;
      };
    };
  };
  "governance_station_id": string;
  "governance_generation": string;
  "authoring_request"?: {
    "schema": "ak.schema.applet_managed_actor_authoring_request.v1";
    "purpose": "provision_bot";
    "basis": {
      "schema": "ak.schema.applet_bot_authoring_request_basis.v1";
      "purpose": "provision_bot";
      "target_station_id": string;
      "applet_id": string;
      "service_id": string;
      "display_name"?: string;
      "registration_event_id": string;
      "authorization_ref": string;
      "registration_epoch_evidence": {
        "did": string;
        "document_digest": string;
        "method_version_evidence": {
          "method": "did:webvh" | "did:key";
          "unversioned_refetch_performed": false;
          [key: string]: unknown;
        } | {
          "method": "did:webvh";
          "unversioned_refetch_performed": false;
          [key: string]: unknown;
        };
        "accepted_signing_keys": Array<{
          "key_ref": string;
          "public_key_digest": string;
        }>;
      };
      "package_digest": string;
      "effective_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "request_id": string;
    };
    "governance_station_id": string;
    "issued_at": string;
    "expires_at": string;
    "proof": {
      "verification_method": string;
      "created_at": string;
      "audience_id": string;
      "signature": string;
    };
  } & {
    "purpose"?: "provision_bot";
    [key: string]: unknown;
  };
};

/** `applet-authority-material.schema.json#/$defs/applet_authority_material_request_body` — closed object schema. */
export type AppletAuthorityMaterialRequestBody = {
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "grant_ids": string[];
};

/** `applet-authority-material.schema.json#/$defs/applet_authority_material_response_body` — closed object schema. */
export type AppletAuthorityMaterialResponseBody = {
  "applet_id": string;
  "service_id": string;
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "registration": {
    "commit": {
      "event_id": string;
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
      "previous_commit_id": string | null;
      "governance_generation": string;
      "authority_ref": string;
      "committed_at": string;
      "producer_signer_fact_digest"?: string;
      "signature": {
        "verification_method": string;
        "created_at": string;
        "signature": string;
      };
    };
    "event": {
      "event_id": string;
      "kind": "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "call_id": string;
      };
      "actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "executed_by"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
      "applet_id"?: string;
      "external_ref"?: {
        "schema"?: string;
        "protocol"?: string;
        "external_instance_id"?: string;
        "external_location_id"?: string;
        "external_event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
      };
      "created_at": string;
      "semantic_refs"?: Array<{
        "id": string;
        "role": "authorized_by";
        "critical": boolean;
      } | {
        "id": string;
        "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
        "critical": boolean;
      }>;
      "payload": Record<string, unknown>;
      "producer_proof": {
        "verification_method": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "signature": string;
      };
    };
    "producer_device_evidence"?: {
      "endpoint_liveness_attestation": {
        "endpoint_bundle_ref": string;
        "device_authorize_event_id": string;
        "attested_at": string;
        "expires_at": string;
        "owner_transfer_acceptance_intent_digest"?: string;
        "verification_method": string;
        "signature": string;
      };
      "service_resolution": {
        "service_id": string;
        "service_kind": string;
        "method_history_evidence": {
          "evidence_kind": "webvh_log";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
          "log_entries": Array<Record<string, unknown>>;
          "witness_records": Array<Record<string, unknown>>;
        } | {
          "evidence_kind": "did_web_document";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        } | {
          "evidence_kind": "did_key_expansion";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        };
        "normalized_did_document": {
          "did": string;
          "contexts": Array<string | Record<string, unknown>>;
          "controller_dids": string[];
          "also_known_as": string[];
          "verification_methods": Array<{
            "verification_method": string;
            "controller_did": string;
            "verification_method_suite": string;
            "public_key_material": Record<string, unknown>;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "authentication": Array<{
            "verification_method": string;
          }>;
          "assertion_methods": Array<{
            "verification_method": string;
          }>;
          "key_agreements": Array<{
            "verification_method": string;
          }>;
          "capability_invocations": Array<{
            "verification_method": string;
          }>;
          "capability_delegations": Array<{
            "verification_method": string;
          }>;
          "services": Array<{
            "uri": string;
            "protocol_names": string[];
            "endpoint": unknown;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "metadata": {
            "primary_handle"?: string;
          };
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        };
      };
    };
    "producer_signer_fact"?: {
      "kind": "realm_device";
      "event_id": string;
      "actor_id": {
        "kind": "realm";
        [key: string]: unknown;
      };
      "verification_method": string;
      "public_key_base64url": string;
      "accepted_at": string;
      "device_id": string;
      "authorization_event_id": string;
      "authorized_device_generation": number;
      "applet_admission"?: {
        "applet_id": string;
        "service_id": string;
        "registration_instance_event_ref": string;
        "registration_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "parent_grant_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "child_grant_commit_ref"?: {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "actor_role": "bot";
        "actor_create_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "manager_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "actor_status_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "device_authorize_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "unique_scope_gateway": boolean;
      };
      "ghost_binding"?: {
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
        "ghost_create_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "ghost_status_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "protocol": string;
        "external_instance_id": string;
      };
    };
  };
  "grant_events": Array<{
    "commit": {
      "event_id": string;
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
      "previous_commit_id": string | null;
      "governance_generation": string;
      "authority_ref": string;
      "committed_at": string;
      "producer_signer_fact_digest"?: string;
      "signature": {
        "verification_method": string;
        "created_at": string;
        "signature": string;
      };
    };
    "event": {
      "event_id": string;
      "kind": "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "call_id": string;
      };
      "actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "executed_by"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
      "applet_id"?: string;
      "external_ref"?: {
        "schema"?: string;
        "protocol"?: string;
        "external_instance_id"?: string;
        "external_location_id"?: string;
        "external_event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
      };
      "created_at": string;
      "semantic_refs"?: Array<{
        "id": string;
        "role": "authorized_by";
        "critical": boolean;
      } | {
        "id": string;
        "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
        "critical": boolean;
      }>;
      "payload": Record<string, unknown>;
      "producer_proof": {
        "verification_method": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "signature": string;
      };
    };
    "producer_device_evidence"?: {
      "endpoint_liveness_attestation": {
        "endpoint_bundle_ref": string;
        "device_authorize_event_id": string;
        "attested_at": string;
        "expires_at": string;
        "owner_transfer_acceptance_intent_digest"?: string;
        "verification_method": string;
        "signature": string;
      };
      "service_resolution": {
        "service_id": string;
        "service_kind": string;
        "method_history_evidence": {
          "evidence_kind": "webvh_log";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
          "log_entries": Array<Record<string, unknown>>;
          "witness_records": Array<Record<string, unknown>>;
        } | {
          "evidence_kind": "did_web_document";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        } | {
          "evidence_kind": "did_key_expansion";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        };
        "normalized_did_document": {
          "did": string;
          "contexts": Array<string | Record<string, unknown>>;
          "controller_dids": string[];
          "also_known_as": string[];
          "verification_methods": Array<{
            "verification_method": string;
            "controller_did": string;
            "verification_method_suite": string;
            "public_key_material": Record<string, unknown>;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "authentication": Array<{
            "verification_method": string;
          }>;
          "assertion_methods": Array<{
            "verification_method": string;
          }>;
          "key_agreements": Array<{
            "verification_method": string;
          }>;
          "capability_invocations": Array<{
            "verification_method": string;
          }>;
          "capability_delegations": Array<{
            "verification_method": string;
          }>;
          "services": Array<{
            "uri": string;
            "protocol_names": string[];
            "endpoint": unknown;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "metadata": {
            "primary_handle"?: string;
          };
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        };
      };
    };
    "producer_signer_fact"?: {
      "kind": "realm_device";
      "event_id": string;
      "actor_id": {
        "kind": "realm";
        [key: string]: unknown;
      };
      "verification_method": string;
      "public_key_base64url": string;
      "accepted_at": string;
      "device_id": string;
      "authorization_event_id": string;
      "authorized_device_generation": number;
      "applet_admission"?: {
        "applet_id": string;
        "service_id": string;
        "registration_instance_event_ref": string;
        "registration_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "parent_grant_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "child_grant_commit_ref"?: {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "actor_role": "bot";
        "actor_create_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "manager_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "actor_status_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "device_authorize_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "unique_scope_gateway": boolean;
      };
      "ghost_binding"?: {
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
        "ghost_create_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "ghost_status_commit_ref": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        };
        "protocol": string;
        "external_instance_id": string;
      };
    };
  }>;
  "current_states": Array<{
    "status": "present";
    "governance_generation": string;
    "effective_stream_head": {
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
      "commit_id": string;
    };
    "current_state": {
      "selector": {
        "kind": "relation";
        "primary_conflict_domain": {
          "domain_kind": "tuple" | "from";
          "relation_kind": string;
          "from_ref": string | {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "to_ref"?: string | {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": unknown | {
        "state": "tombstoned";
        [key: string]: unknown;
      };
    } | {
      "selector": {
        "kind": "moderation_state";
        "target_ref": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "active_decisions": Array<{
          "decision_event_id": string;
          "issuer_id": string;
          "decision": "hard_deny" | "quarantine" | "require_review";
          "action"?: "deny_join" | "deny_restricted_join" | "deny_invite" | "deny_write" | "deny_federation" | "quarantine_message" | "require_review" | "redact_on_accept" | "shadow_collapse";
          "reason_code"?: string;
          "request_canonical_digest": string;
          "expires_at"?: string;
        }>;
      };
    } | {
      "selector": {
        "kind": "agent_interaction";
        "agent_account_id": {
          "principal_id": string;
          "station_id": string;
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "controller_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "interaction_mode": "private" | "public";
      };
    } | {
      "selector": {
        "kind": "agent_action_request_decision";
        "controller_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "realm_id": string;
        "request_event_id": string;
      };
      "revision"?: {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "request_event_id": string;
        "decision": "approved" | "closed_expired";
        "approve_event_id"?: string;
        "commit_id"?: string;
        "committed_at": string;
      };
    } | {
      "selector": {
        "kind": "capability_grant";
        "grant_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "realm_id"?: string;
        "issuer_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "subject": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        } | {
          "kind": "condition";
          "required_claims": unknown[];
        };
        "actions": Array<"ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.join" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.pause" | "ak.agent.provision_identity" | "ak.agent.publish" | "ak.agent.replace_participation" | "ak.agent.resume" | "ak.applet.bot.provision" | "ak.applet.bridge_error" | "ak.applet.configure" | "ak.applet.join" | "ak.applet.publish" | "ak.audit.accessed" | "ak.call.join" | "ak.call.moderate" | "ak.call.record" | "ak.call.screen_share" | "ak.call.signal.send" | "ak.call.transcribe" | "ak.capability.grant" | "ak.capability.revoke" | "ak.contact.scope.update" | "ak.event.read" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.member.leave.own" | "ak.member.rejoin.own" | "ak.message.create" | "ak.message.mention.broadcast" | "ak.message.redact" | "ak.message.redact.own" | "ak.message.revise" | "ak.message.revise.own" | "ak.message.stream.send" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.object.archive" | "ak.object.read" | "ak.object.read_content" | "ak.object.read_history" | "ak.object.read_metadata" | "ak.object.restore" | "ak.object.stage.set" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.manage" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.reaction.remove.others" | "ak.read_cursor.advance" | "ak.realm.actor.audit" | "ak.realm.actor.manage" | "ak.realm.actor.update" | "ak.realm.admin" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.create" | "ak.realm.default_strand.set" | "ak.realm.discover" | "ak.realm.freeze" | "ak.realm.ghost.audit" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.resolve" | "ak.realm.ghost.status.set" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.member_origin.read" | "ak.realm.notification.audit" | "ak.realm.owner" | "ak.realm.plaintext_visible_services" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.search_policy" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.receipt.broadcast" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.ensure" | "ak.sidecar.exchange.control" | "ak.sidecar.write" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.read" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set" | "ak.typing.broadcast">;
        "resources": Array<{
          "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
          "realm_id"?: string;
          "space_id"?: string;
          "object_kind"?: string;
          "object_ref"?: string;
          "strand_id"?: string;
          "message_id"?: string;
          "relation_kind"?: string;
          "relation_id"?: string;
          "event_id"?: string;
          "actor_id"?: {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "schema_ref"?: string;
          "policy_id"?: string;
          "invite_id"?: string;
          "blob_ref"?: string;
          "realm_ghost_id"?: {
            "realm_id": string;
            "ghost_id": string;
          };
        }>;
        "constraints"?: Array<{
          "constraint_key"?: string;
          "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
          "effect": "allow" | "deny" | "quarantine" | "require_review";
          "constraint_subkind"?: "claim" | "approval" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
          "applies_to_actions"?: string[];
          "not_before"?: string;
          "expires_at"?: string;
          "recurrence"?: {
            "frequency"?: "daily" | "weekly" | "monthly" | "custom";
            "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
            "window_start"?: string;
            "window_end"?: string;
            "timezone"?: string;
          };
          "max_duration_ms"?: number;
          "max_session_duration_ms"?: number;
          "message_edit_window_ms"?: number;
          "message_redact_window_ms"?: number;
          "redact_after_window_allowed"?: boolean;
          "condition"?: {
            "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
          };
          "allowed_write_fields"?: string[];
          "denied_write_fields"?: string[];
          "allowed_read_fields"?: string[];
          "denied_read_fields"?: string[];
          "sensitive_fields"?: string[];
          "sensitive_handling"?: "redact" | "hash" | "omit";
          "allowed_object_kinds"?: string[];
          "denied_object_kinds"?: string[];
          "allowed_space_kinds"?: string[];
          "denied_space_kinds"?: string[];
          "allowed_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
          "denied_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
          "allowed_strand_ids"?: string[];
          "denied_strand_ids"?: string[];
          "allowed_space_ids"?: string[];
          "denied_space_ids"?: string[];
          "allowed_session_chain_handles"?: string[];
          "allowed_relation_kinds"?: string[];
          "allowed_from_container_refs"?: string[];
          "allowed_to_container_refs"?: string[];
          "active_strand_count_override_allowed"?: boolean;
          "allowed_tracks"?: string[];
          "denied_tracks"?: string[];
          "blob_presign_scope"?: {
            "allowed_purposes": Array<"media_inline" | "thumbnail" | "download">;
            "blob_ref_pattern"?: string;
            "realm_ids"?: string[];
          };
          "allowed_data_labels"?: string[];
          "allowed_endpoints"?: string[];
          "max_authority_depth"?: number;
          "authority_regrant_allowed"?: boolean;
          "applet_id"?: string;
          "executed_by"?: {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "registration_epoch"?: string;
          "ghost_external_namespace"?: {
            "protocol": string;
            "external_instance_id": string;
          };
          "blob_max_bytes"?: number;
          "blob_presign_max_ttl_ms"?: number;
          "max_total_blob_bytes"?: number;
          "max_artifact_bytes"?: number;
          "max_operation_count"?: number;
          "period_ms"?: number;
          "burst_operation_count"?: number;
          "constraint_scope"?: "per_actor" | "per_space" | "per_realm" | "global";
          "max_resource_count"?: number;
          "resource_kind"?: string;
          "approval_required"?: boolean;
          "approval_principal_ids"?: string[];
          "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
          "timeout_ms"?: number;
          "approval_threshold"?: "majority" | "unanimous" | number;
          "required_claims"?: unknown[];
          "trusted_claim_issuer_ids"?: string[];
          "claim_refresh_required"?: boolean;
          "claim_max_age_ms"?: number;
          "allowed_history_access_values"?: Array<"since_join" | "all_history_for_current_members">;
          "redacted_history_allowed"?: boolean;
          "encryption_required"?: boolean;
          "min_encryption_level"?: "none" | "mls_rfc9420" | "external";
          "plaintext_fallback_allowed"?: boolean;
          "audit_trail_required"?: boolean;
          "key_rotation_period_ms"?: number;
          "max_key_age_ms"?: number;
          "key_backup_required"?: boolean;
          "approved_key_issuer_ids"?: string[];
          "allowed_managed_actor_roles"?: "bot"[];
          "grantee_join_commit_id"?: string;
          "allowed_channel_bindings"?: Array<{
            "protocol": string;
            "external_instance_id": string;
            "external_location_id": string;
            "strand_id": string;
          }>;
          "ghost_lookup_namespaces"?: Array<{
            "protocol": string;
            "external_instance_id": string;
          }>;
        }>;
        "status": "active" | "revoked" | "relinquished";
        "issuer_authority_refs": Array<{
          "kind": "grant";
          "grant_id": string;
        } | {
          "kind": "realm_root";
          "realm_id": string;
          "authority_event_id": string;
          "authority_generation": string;
        } | {
          "kind": "owned_agent";
          "realm_id": string;
          "controller_account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "controller_join_event_id": string;
          "agent_join_event_id": string;
        }>;
        "authority_depth": number;
        "authority_root_ref": {
          "kind": "realm_root";
          "realm_id": string;
          "authority_event_id": string;
          "authority_generation": string;
        } | {
          "kind": "owned_agent";
          "realm_id": string;
          "controller_account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "controller_join_event_id": string;
          "agent_join_event_id": string;
        };
        "issued_at": string;
        "updated_by"?: {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "updated_at"?: string;
        "revoked_by"?: {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "revoked_at"?: string;
      };
    } | {
      "selector": {
        "kind": "calendar_schedule_source";
        "strand_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "effective_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "realm_genesis";
        } | {
          "kind": "realm_control";
          "realm_id": string;
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          };
          "call_id": string;
        };
        "source": {
          "event_id": string;
          "commit_id": string;
          "stream_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_control";
            "realm_id": string;
          };
          "stream_position": number;
        } | null;
        "strand_revision": {
          "commit_id": string;
          "stream_position": number;
        };
        "metadata_context": {
          "source": {
            "event_id": string;
            "commit_id": string;
            "stream_ref": {
              "kind": "realm";
              "realm_id": string;
            } | {
              "kind": "realm_control";
              "realm_id": string;
            };
            "stream_position": number;
          };
          "event_kind": "ak.strand.create" | "ak.strand.update";
          "signer_actor_id": {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "payload_digest": string;
        } | null;
      };
    } | {
      "selector": {
        "kind": "policy";
        "policy_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "realm_id"?: string;
        "policy_kind": "access" | "encryption" | "retention" | "federation" | "moderation" | "discoverability" | "join" | "history_access" | "plaintext_visibility" | "media" | "applet" | "agent";
        "rules": Array<{
          "rule_key": string;
          "kind": "action" | "resource" | "server" | "actor" | "temporal" | "rate_limit" | "crypto" | "moderation" | "extension" | "agent" | "applet";
          "effect": "allow" | "deny" | "quarantine" | "require_review";
          "priority"?: number;
          "actions"?: string[];
          "resources"?: Array<{
            "kind": "realm" | "strand" | "space" | "object" | "service";
            "realm_id"?: string;
            "resource_ref"?: string;
          }>;
          "servers"?: Array<{
            "kind": "service_id" | "domain" | "trust_domain";
            "service_id"?: string;
            "domain"?: string;
            "subdomains_matched"?: boolean;
            "trust_domain"?: string;
          }>;
          "conditions"?: Record<string, unknown>;
          "schema_ref"?: string;
          "profile_ref"?: string;
          "parameters"?: Record<string, unknown>;
          "agent_target"?: {
            "kind": "all";
          } | {
            "kind": "controller";
            "controller_account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "agent";
            "agent_account_id": {
              "principal_id": string;
              "station_id": string;
            };
          };
          "agent_operations"?: Array<"join" | "authorize" | "execute" | "read" | "deliver" | "publish" | "serve">;
          "applet_target"?: {
            "kind": "all";
          } | {
            "kind": "applet";
            "applet_id": string;
          } | {
            "kind": "requester";
            "actor_id": {
              "kind": "account";
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
            } | {
              "kind": "service";
              "service_id": string;
            } | {
              "kind": "realm";
              "realm_actor_id": {
                "realm_id": string;
                "bot_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            };
          } | {
            "kind": "installation";
            "applet_id": string;
            "service_id": string;
            "effective_scope": {
              "kind": "realm";
              "realm_id": string;
            };
          } | {
            "kind": "managed_actor";
            "actor_id": {
              "kind": "realm";
              [key: string]: unknown;
            } | {
              "kind": "ghost";
              [key: string]: unknown;
            };
          };
          "applet_operations"?: Array<"install" | "create_bot" | "map_ghost" | "join" | "authorize" | "execute" | "read" | "deliver" | "publish" | "serve" | "invoke">;
          "review_requirement"?: {
            "approver_actor_ids": Array<{
              "kind": "account";
              [key: string]: unknown;
            }>;
            "min_approver_count": number;
            "max_age_ms": number;
          };
        }>;
        "default_effect": "allow" | "deny" | "quarantine" | "require_review";
        "default_review_requirement"?: {
          "approver_actor_ids": Array<{
            "kind": "account";
            [key: string]: unknown;
          }>;
          "min_approver_count": number;
          "max_age_ms": number;
        };
        "default_operations"?: Array<"join" | "publish" | "create_bot" | "map_ghost">;
        "priority"?: number;
        "not_before"?: string;
        "expires_at"?: string;
        "created_by": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "created_at": string;
        "updated_by"?: {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "updated_at"?: string;
      } | {
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "policy_revision": number;
        "supersedes_id": null | string;
        "trust_domain": string;
        "cooldown_ms"?: number;
        "methods": Array<{
          "kind": "did_root";
        } | {
          "kind": "recovery_unlock";
          "keys": Array<{
            "verification_method": string;
            "public_key_multibase": string;
            "signature_algorithm": "Ed25519";
            "backup_hpke": {
              "key_agreement_ref": string;
              "key_agreement_algorithm": "X25519";
              "public_key_multibase": string;
              "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
              "use": "backup_hpke";
              "not_before": string;
              "expires_at": string;
              "revoked_at"?: string;
            };
            "not_before": string;
            "expires_at": string;
            "revoked_at"?: string;
          }>;
        } | {
          "kind": "device_quorum";
          "min_device_count": number;
          "member_ids": string[];
        } | {
          "kind": "trusted_recovery_service";
          "services": Array<{
            "service_id": string;
            "audience": string;
            "authorization_verification_method": string;
          }>;
        }>;
        "issued_at": string;
        "not_before"?: string;
        "expires_at"?: string;
        "signature_proof": {
          "verification_method": string;
          "signature_algorithm": "Ed25519";
          "signature": string;
        };
      };
    } | {
      "selector": {
        "kind": "applet_registration";
        "applet_id": string;
        "service_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "expected_commit_id": string | null;
        "controller_principal_id": string;
        "base_url": string;
        "claimed_profiles": string[];
        "protocols": string[];
        "namespaces": {
          "realms": Array<{
            "exclusive": boolean;
            "pattern": string;
          }>;
          "handles": Array<{
            "exclusive": boolean;
            "pattern": string;
          }>;
        };
        "events_subscribed": boolean;
        "signals_subscribed": boolean;
        "rate_limited": boolean;
        "requested_scopes": string[];
        "registration_epoch": string;
        "webhook_signature_policy": {
          "key_ref": string;
          "accepted_signature_algorithms": Array<"ed25519" | "ecdsa-p256-sha256">;
          "signature_header"?: string;
          "kind": "http_message_signature";
        };
        "manifest": {
          "claimed_profiles": string[];
          "limits": {
            "max_transaction_event_count"?: number;
            "max_payload_bytes"?: number;
            "max_transaction_count_per_minute"?: number;
          };
          "ghost_policy": {
            "enabled": boolean;
            "accountability_template"?: string;
          };
          "delegation_policy": {
            "enabled": boolean;
          };
          "e2ee_policy": {
            "enabled": boolean;
            "mls_join_requested"?: boolean;
          };
          "widget"?: {
            "schema": "ak.schema.applet_widget_declaration.v1";
            "widget_origin": string;
            "csp": string;
            "token_scope": {
              "actions": string[];
              "resources": Array<{
                "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
                "realm_id"?: string;
                "space_id"?: string;
                "object_kind"?: string;
                "object_ref"?: string;
                "strand_id"?: string;
                "message_id"?: string;
                "relation_kind"?: string;
                "relation_id"?: string;
                "event_id"?: string;
                "actor_id"?: {
                  "kind": "account";
                  "account_id": {
                    "principal_id": string;
                    "station_id": string;
                  };
                } | {
                  "kind": "service";
                  "service_id": string;
                } | {
                  "kind": "realm";
                  "realm_actor_id": {
                    "realm_id": string;
                    "bot_id": string;
                  };
                } | {
                  "kind": "ghost";
                  "realm_ghost_id": {
                    "realm_id": string;
                    "ghost_id": string;
                  };
                };
                "schema_ref"?: string;
                "policy_id"?: string;
                "invite_id"?: string;
                "blob_ref"?: string;
                "realm_ghost_id"?: {
                  "realm_id": string;
                  "ghost_id": string;
                };
              }>;
              "realm_ids"?: string[];
              "expires_at": string;
              "max_ttl_ms"?: number;
            };
            "consent_required": boolean;
          };
          "command_catalog"?: {
            "commands": Array<{
              "command_key": string;
              "title": string;
              "description"?: string;
              "contexts": Array<"composer" | "message" | "strand">;
              "binding": {
                "kind": "bot_message";
              } | {
                "kind": "widget";
                "external_disclosure_required": boolean;
              };
              "parameters"?: Array<{
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "string";
                "parameter_required": boolean;
                "max_code_point_count": number;
                "default_value"?: string;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "integer";
                "parameter_required": boolean;
                "min_value": number;
                "max_value": number;
                "default_value"?: number;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "boolean";
                "parameter_required": boolean;
                "default_value"?: boolean;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "enum";
                "parameter_required": boolean;
                "options": Array<{
                  "option_key": string;
                  "title": string;
                }>;
                "default_value"?: string;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "string_list";
                "parameter_required": boolean;
                "max_item_count": number;
                "max_code_point_count": number;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "actor_ref";
                "parameter_required": boolean;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "strand_ref";
                "parameter_required": boolean;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "context_strand_ref";
                "parameter_required": true;
              } | {
                "parameter_key": string;
                "title": string;
                "description"?: string;
                "parameter_kind": "context_message_ref";
                "parameter_required": true;
              }>;
            }>;
          };
          "registration_epoch_evidence": {
            "did": string;
            "document_digest": string;
            "method_version_evidence": {
              "method": "did:webvh" | "did:key";
              "unversioned_refetch_performed": false;
              [key: string]: unknown;
            } | {
              "method": "did:webvh";
              "unversioned_refetch_performed": false;
              [key: string]: unknown;
            };
            "accepted_signing_keys": Array<{
              "key_ref": string;
              "public_key_digest": string;
            }>;
          };
        };
        "proof": {
          "verification_method": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "signature": string;
        };
      };
    } | {
      "selector": {
        "kind": "member_join_origin";
        "actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "method": "creator" | "direct_invite" | "invite_link" | "knock_admitted" | "controller_added" | "self_join";
        "joined_at": string;
        "preceded_by_knock": boolean;
      };
    } | {
      "selector": {
        "kind": "strand_watch";
        "strand_id": string;
        "watcher_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": null | {
        "level": "mentions_only" | "participating" | "all" | "muted";
        "level_public"?: boolean;
      };
    } | {
      "selector": {
        "kind": "actor_profile_realm_override";
        "actor_profile_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "display_name"?: string;
        "handle"?: string;
        "agent_slug"?: string;
        "avatar_blob_ref"?: string;
        "accountable_principal_ids"?: string[];
        "profile_fields"?: {
          "biography"?: string;
          "status_message"?: string;
          "applet_interaction"?: {
            "effective_scope": {
              "kind": "realm";
              "realm_id": string;
            };
            "interaction_visibility": "private" | "public";
          };
        };
      };
    } | {
      "selector": {
        "kind": "message_revision";
        "message_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "strand_id": string;
        "track_name": "discussion";
        "content"?: {
          "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
          "body": string;
          "format"?: "plain" | "markdown" | "prosemirror_json";
          "formatted_body"?: string | Record<string, unknown>;
          "parts"?: Array<{
            "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
            "body": string;
            "format"?: "plain" | "markdown" | "prosemirror_json";
            "formatted_body"?: string | Record<string, unknown>;
            "parts"?: Array<{
              "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
              "body": string;
              "format"?: "plain" | "markdown" | "prosemirror_json";
              "formatted_body"?: string | Record<string, unknown>;
              "parts"?: Array<{
                "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                "body": string;
                "format"?: "plain" | "markdown" | "prosemirror_json";
                "formatted_body"?: string | Record<string, unknown>;
                "parts"?: Array<{
                  "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                  "body": string;
                  "format"?: "plain" | "markdown" | "prosemirror_json";
                  "formatted_body"?: string | Record<string, unknown>;
                  "parts"?: Array<{
                    "kind": unknown;
                    "body": string;
                    "format"?: "plain" | "markdown" | "prosemirror_json";
                    "formatted_body"?: string | Record<string, unknown>;
                    "parts"?: Array<{
                      "kind": unknown;
                      "body": unknown;
                      "format"?: unknown;
                      "formatted_body"?: unknown;
                      "parts"?: unknown;
                      "mentions"?: unknown;
                      "audience_mentions"?: unknown;
                      "attachments"?: unknown;
                      "reply_context"?: unknown;
                    }>;
                    "mentions"?: unknown[];
                    "audience_mentions"?: unknown[];
                    "attachments"?: Array<Record<string, unknown>>;
                    "reply_context"?: {
                      "message_ref"?: string;
                      "sender_actor_id"?: unknown;
                      "excerpt"?: string;
                    };
                  }>;
                  "mentions"?: unknown[];
                  "audience_mentions"?: Array<{
                    "kind": "audience_mention";
                    "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                    "mention_text_original"?: string;
                    "resolved_at"?: unknown;
                  }>;
                  "attachments"?: Array<Record<string, unknown>>;
                  "reply_context"?: {
                    "message_ref"?: string;
                    "sender_actor_id"?: {
                      "kind": "account";
                      "account_id": {
                        "principal_id": unknown;
                        "station_id": unknown;
                      };
                    } | {
                      "kind": "service";
                      "service_id": string;
                    } | {
                      "kind": "realm";
                      "realm_actor_id": {
                        "realm_id": unknown;
                        "bot_id": unknown;
                      };
                    } | {
                      "kind": "ghost";
                      "realm_ghost_id": {
                        "realm_id": unknown;
                        "ghost_id": unknown;
                      };
                    };
                    "excerpt"?: string;
                  };
                }>;
                "mentions"?: unknown[];
                "audience_mentions"?: Array<{
                  "kind": "audience_mention";
                  "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                  "mention_text_original"?: string;
                  "resolved_at"?: string;
                }>;
                "attachments"?: Array<Record<string, unknown>>;
                "reply_context"?: {
                  "message_ref"?: string;
                  "sender_actor_id"?: {
                    "kind": "account";
                    "account_id": {
                      "principal_id": string;
                      "station_id": string;
                    };
                  } | {
                    "kind": "service";
                    "service_id": string;
                  } | {
                    "kind": "realm";
                    "realm_actor_id": {
                      "realm_id": string;
                      "bot_id": string;
                    };
                  } | {
                    "kind": "ghost";
                    "realm_ghost_id": {
                      "realm_id": string;
                      "ghost_id": string;
                    };
                  };
                  "excerpt"?: string;
                };
              }>;
              "mentions"?: unknown[];
              "audience_mentions"?: Array<{
                "kind": "audience_mention";
                "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                "mention_text_original"?: string;
                "resolved_at"?: string;
              }>;
              "attachments"?: Array<Record<string, unknown>>;
              "reply_context"?: {
                "message_ref"?: string;
                "sender_actor_id"?: {
                  "kind": "account";
                  "account_id": {
                    "principal_id": string;
                    "station_id": string;
                  };
                } | {
                  "kind": "service";
                  "service_id": string;
                } | {
                  "kind": "realm";
                  "realm_actor_id": {
                    "realm_id": string;
                    "bot_id": string;
                  };
                } | {
                  "kind": "ghost";
                  "realm_ghost_id": {
                    "realm_id": string;
                    "ghost_id": string;
                  };
                };
                "excerpt"?: string;
              };
            }>;
            "mentions"?: unknown[];
            "audience_mentions"?: Array<{
              "kind": "audience_mention";
              "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
              "mention_text_original"?: string;
              "resolved_at"?: string;
            }>;
            "attachments"?: Array<Record<string, unknown>>;
            "reply_context"?: {
              "message_ref"?: string;
              "sender_actor_id"?: {
                "kind": "account";
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
              } | {
                "kind": "service";
                "service_id": string;
              } | {
                "kind": "realm";
                "realm_actor_id": {
                  "realm_id": string;
                  "bot_id": string;
                };
              } | {
                "kind": "ghost";
                "realm_ghost_id": {
                  "realm_id": string;
                  "ghost_id": string;
                };
              };
              "excerpt"?: string;
            };
          }>;
          "mentions"?: unknown[];
          "audience_mentions"?: Array<{
            "kind": "audience_mention";
            "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
            "mention_text_original"?: string;
            "resolved_at"?: string;
          }>;
          "attachments"?: Array<Record<string, unknown>>;
          "reply_context"?: {
            "message_ref"?: string;
            "sender_actor_id"?: {
              "kind": "account";
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
            } | {
              "kind": "service";
              "service_id": string;
            } | {
              "kind": "realm";
              "realm_actor_id": {
                "realm_id": string;
                "bot_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            };
            "excerpt"?: string;
          };
        };
        "encrypted_content"?: {
          "version": "1.0";
          "content_type": string;
          "encryption_profile": "ak.encryption.epoch_content_aead.v1";
          "encryption_context": {
            "epoch": string;
            "group_state_event_id": string;
            "routing_context"?: {
              "target_ref": string;
              "routing_tag": string;
            };
            "content_key_salt": string;
            "root_ref": string;
            "key_commitment": string;
          };
          "ciphertext": string;
        } & {
          "content_type"?: "application/vnd.arkret.message+json";
          [key: string]: unknown;
        };
        "metadata"?: {
          "fields"?: Record<string, never>;
          "sidecar_exchange_binding"?: {
            "schema": "ak.schema.sidecar_event_exchange_binding.v1";
            "exchange_handle": string;
            "role": "request" | "user_facing_response" | "internal";
            "request_event_id"?: string;
            "exchange_completed"?: true;
            "coordinator_assignment_event_id"?: string;
            "request_context"?: {
              "source_track_ref"?: {
                "realm_id": string;
                "strand_id": string;
                "track_name": string;
              };
              "source_hlc": string;
              "client_order_key": string;
              "addressed_agent_ids": string[];
              "coordinator_agent_id"?: string;
              "source_event_id"?: string;
            };
          };
          "sidecar_exchange_ref"?: {
            "request_event_id": string;
          };
        };
        "encrypted_metadata"?: {
          "version": "1.0";
          "content_type": string;
          "encryption_profile": "ak.encryption.epoch_content_aead.v1";
          "encryption_context": {
            "epoch": string;
            "group_state_event_id": string;
            "routing_context"?: {
              "target_ref": string;
              "routing_tag": string;
            };
            "content_key_salt": string;
            "root_ref": string;
            "key_commitment": string;
          };
          "ciphertext": string;
        } & {
          "content_type"?: "application/vnd.arkret.message-metadata+json";
          [key: string]: unknown;
        };
        "blob_refs"?: string[];
        "reply_to_id"?: string;
        "poll_response_heads"?: Array<{
          "poll_event_id": string;
          "response_event_id": string;
        }>;
      } | {
        "message_id": string;
        "expected_commit_id": string;
        "creation_context": {
          "strand_id"?: string;
          "created_by": {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "created_at": string;
        };
        "track_name"?: "discussion";
        "content"?: {
          "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
          "body": string;
          "format"?: "plain" | "markdown" | "prosemirror_json";
          "formatted_body"?: string | Record<string, unknown>;
          "parts"?: Array<{
            "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
            "body": string;
            "format"?: "plain" | "markdown" | "prosemirror_json";
            "formatted_body"?: string | Record<string, unknown>;
            "parts"?: Array<{
              "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
              "body": string;
              "format"?: "plain" | "markdown" | "prosemirror_json";
              "formatted_body"?: string | Record<string, unknown>;
              "parts"?: Array<{
                "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                "body": string;
                "format"?: "plain" | "markdown" | "prosemirror_json";
                "formatted_body"?: string | Record<string, unknown>;
                "parts"?: Array<{
                  "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                  "body": string;
                  "format"?: "plain" | "markdown" | "prosemirror_json";
                  "formatted_body"?: string | Record<string, unknown>;
                  "parts"?: Array<{
                    "kind": unknown;
                    "body": string;
                    "format"?: "plain" | "markdown" | "prosemirror_json";
                    "formatted_body"?: string | Record<string, unknown>;
                    "parts"?: Array<{
                      "kind": unknown;
                      "body": unknown;
                      "format"?: unknown;
                      "formatted_body"?: unknown;
                      "parts"?: unknown;
                      "mentions"?: unknown;
                      "audience_mentions"?: unknown;
                      "attachments"?: unknown;
                      "reply_context"?: unknown;
                    }>;
                    "mentions"?: unknown[];
                    "audience_mentions"?: unknown[];
                    "attachments"?: Array<Record<string, unknown>>;
                    "reply_context"?: {
                      "message_ref"?: string;
                      "sender_actor_id"?: unknown;
                      "excerpt"?: string;
                    };
                  }>;
                  "mentions"?: unknown[];
                  "audience_mentions"?: Array<{
                    "kind": "audience_mention";
                    "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                    "mention_text_original"?: string;
                    "resolved_at"?: unknown;
                  }>;
                  "attachments"?: Array<Record<string, unknown>>;
                  "reply_context"?: {
                    "message_ref"?: string;
                    "sender_actor_id"?: {
                      "kind": "account";
                      "account_id": {
                        "principal_id": unknown;
                        "station_id": unknown;
                      };
                    } | {
                      "kind": "service";
                      "service_id": string;
                    } | {
                      "kind": "realm";
                      "realm_actor_id": {
                        "realm_id": unknown;
                        "bot_id": unknown;
                      };
                    } | {
                      "kind": "ghost";
                      "realm_ghost_id": {
                        "realm_id": unknown;
                        "ghost_id": unknown;
                      };
                    };
                    "excerpt"?: string;
                  };
                }>;
                "mentions"?: unknown[];
                "audience_mentions"?: Array<{
                  "kind": "audience_mention";
                  "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                  "mention_text_original"?: string;
                  "resolved_at"?: string;
                }>;
                "attachments"?: Array<Record<string, unknown>>;
                "reply_context"?: {
                  "message_ref"?: string;
                  "sender_actor_id"?: {
                    "kind": "account";
                    "account_id": {
                      "principal_id": string;
                      "station_id": string;
                    };
                  } | {
                    "kind": "service";
                    "service_id": string;
                  } | {
                    "kind": "realm";
                    "realm_actor_id": {
                      "realm_id": string;
                      "bot_id": string;
                    };
                  } | {
                    "kind": "ghost";
                    "realm_ghost_id": {
                      "realm_id": string;
                      "ghost_id": string;
                    };
                  };
                  "excerpt"?: string;
                };
              }>;
              "mentions"?: unknown[];
              "audience_mentions"?: Array<{
                "kind": "audience_mention";
                "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                "mention_text_original"?: string;
                "resolved_at"?: string;
              }>;
              "attachments"?: Array<Record<string, unknown>>;
              "reply_context"?: {
                "message_ref"?: string;
                "sender_actor_id"?: {
                  "kind": "account";
                  "account_id": {
                    "principal_id": string;
                    "station_id": string;
                  };
                } | {
                  "kind": "service";
                  "service_id": string;
                } | {
                  "kind": "realm";
                  "realm_actor_id": {
                    "realm_id": string;
                    "bot_id": string;
                  };
                } | {
                  "kind": "ghost";
                  "realm_ghost_id": {
                    "realm_id": string;
                    "ghost_id": string;
                  };
                };
                "excerpt"?: string;
              };
            }>;
            "mentions"?: unknown[];
            "audience_mentions"?: Array<{
              "kind": "audience_mention";
              "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
              "mention_text_original"?: string;
              "resolved_at"?: string;
            }>;
            "attachments"?: Array<Record<string, unknown>>;
            "reply_context"?: {
              "message_ref"?: string;
              "sender_actor_id"?: {
                "kind": "account";
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
              } | {
                "kind": "service";
                "service_id": string;
              } | {
                "kind": "realm";
                "realm_actor_id": {
                  "realm_id": string;
                  "bot_id": string;
                };
              } | {
                "kind": "ghost";
                "realm_ghost_id": {
                  "realm_id": string;
                  "ghost_id": string;
                };
              };
              "excerpt"?: string;
            };
          }>;
          "mentions"?: unknown[];
          "audience_mentions"?: Array<{
            "kind": "audience_mention";
            "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
            "mention_text_original"?: string;
            "resolved_at"?: string;
          }>;
          "attachments"?: Array<Record<string, unknown>>;
          "reply_context"?: {
            "message_ref"?: string;
            "sender_actor_id"?: {
              "kind": "account";
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
            } | {
              "kind": "service";
              "service_id": string;
            } | {
              "kind": "realm";
              "realm_actor_id": {
                "realm_id": string;
                "bot_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            };
            "excerpt"?: string;
          };
        };
        "encrypted_content"?: {
          "version": "1.0";
          "content_type": string;
          "encryption_profile": "ak.encryption.epoch_content_aead.v1";
          "encryption_context": {
            "epoch": string;
            "group_state_event_id": string;
            "routing_context"?: {
              "target_ref": string;
              "routing_tag": string;
            };
            "content_key_salt": string;
            "root_ref": string;
            "key_commitment": string;
          };
          "ciphertext": string;
        } & {
          "content_type"?: "application/vnd.arkret.message+json";
          [key: string]: unknown;
        };
        "metadata"?: {
          "fields"?: Record<string, never>;
          "sidecar_exchange_binding"?: {
            "schema": "ak.schema.sidecar_event_exchange_binding.v1";
            "exchange_handle": string;
            "role": "request" | "user_facing_response" | "internal";
            "request_event_id"?: string;
            "exchange_completed"?: true;
            "coordinator_assignment_event_id"?: string;
            "request_context"?: {
              "source_track_ref"?: {
                "realm_id": string;
                "strand_id": string;
                "track_name": string;
              };
              "source_hlc": string;
              "client_order_key": string;
              "addressed_agent_ids": string[];
              "coordinator_agent_id"?: string;
              "source_event_id"?: string;
            };
          };
          "sidecar_exchange_ref"?: {
            "request_event_id": string;
          };
        };
        "encrypted_metadata"?: {
          "version": "1.0";
          "content_type": string;
          "encryption_profile": "ak.encryption.epoch_content_aead.v1";
          "encryption_context": {
            "epoch": string;
            "group_state_event_id": string;
            "routing_context"?: {
              "target_ref": string;
              "routing_tag": string;
            };
            "content_key_salt": string;
            "root_ref": string;
            "key_commitment": string;
          };
          "ciphertext": string;
        } & {
          "content_type"?: "application/vnd.arkret.message-metadata+json";
          [key: string]: unknown;
        };
        "reason"?: string;
      };
    } | {
      "selector": {
        "kind": "object_redaction";
        "target_ref": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "assertions": Array<{
          "tag_id": string;
          "value": {
            "message_id": string;
            "track_name"?: "discussion";
            "reason"?: string;
            "preserve"?: string[];
          } | {
            "target_ref": string;
            "reason"?: string;
            "preserve"?: string[];
          };
        }>;
        "redacted_message"?: unknown | {
          "state": "redacted";
          [key: string]: unknown;
        };
        "redacted_event_stub"?: {
          "event_id": string;
          "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
          "scope_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "realm_genesis";
          } | {
            "kind": "realm_control";
            "realm_id": string;
          } | {
            "kind": "call";
            "parent_scope": {
              "kind": "realm";
              "realm_id": string;
            };
            "call_id": string;
          };
          "actor_id"?: {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "created_at"?: string;
          "redaction_revision": {
            "commit_id": string;
            "stream_position": number;
          };
        };
      };
    } | {
      "selector": {
        "kind": "mls_group";
        "scope_ref": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "realm_genesis";
        } | {
          "kind": "realm_control";
          "realm_id": string;
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          };
          "call_id": string;
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "genesis_event_id": string;
        "cipher_suite": string;
        "current_mls_commit_event_id": string;
        "epoch": string;
        "current_key_access_revision": string;
        "covered_key_access_revision": string;
        "public_tree_ref": string;
      };
    } & {
      "selector"?: {
        "kind": "mls_group";
        "scope_ref": {
          "kind": "realm";
          "realm_id": string;
        };
      };
      [key: string]: unknown;
    } | {
      "selector": {
        "kind": "sidecar";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "source_realm_id": string;
        "controller_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "state": "active" | "suspended" | "tombstoned";
        "state_changed_at"?: string;
        "created_at": string;
        "updated_at"?: string;
      };
    } | {
      "selector": {
        "kind": "sidecar_context";
        "realm_id": string;
        "source_context_ref": {
          "kind": "strand";
          "strand_id": string;
        } | {
          "kind": "relation";
          "relation_id": string;
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "revision": number;
        "predecessor_event_id"?: string;
      };
    } | {
      "selector": {
        "kind": "sidecar_exchange_controls";
        "realm_id": string;
        "strand_id": string;
        "control_event_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "version": "1.0";
        "content_type": string;
        "encryption_profile": "ak.encryption.epoch_content_aead.v1";
        "encryption_context": {
          "epoch": string;
          "group_state_event_id": string;
          "routing_context"?: {
            "target_ref": string;
            "routing_tag": string;
          };
          "content_key_salt": string;
          "root_ref": string;
          "key_commitment": string;
        };
        "ciphertext": string;
      };
    };
    "attribution"?: {
      "inviter_account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "link_creator_account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "admitted_by_actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
    } | {
      "controller_actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
    };
    "carrier_event_ref"?: {
      "event_id": string;
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
    };
  }>;
  "current_binding": {
    "status": "active";
    "registration_ref": {
      "event_id": string;
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
    };
    "registration_epoch": string;
    "service_id": string;
  } | {
    "status": "inactive";
  };
};

/** `applet-device-authentication.schema.json` — closed object schema. */
export type AppletManagedDeviceMetadata = {
  "actor_id": {
    "kind": "realm";
    [key: string]: unknown;
  };
  "device_id": string;
  "authorization_event_id": string;
  "applet_id": string;
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
};

/** `realm-join-intake.schema.json#/$defs/self_prepare_request_body` — closed object schema. */
export type RealmJoinPrepareRequestBody = {
  "request_id": string;
  "target": {
    "realm_id": string;
    "invite_id"?: string;
    "authority_locator_hints": Array<{
      "service_kind": "station";
      "service_id": string;
      "endpoint_url"?: string;
      "source": "invite" | "directory" | "cache";
    }>;
    "realm_invite_link_id"?: string;
  };
  "intent": {
    "kind": "invite_accept";
    "invite_id": string;
  } | {
    "kind": "member_join" | "knock";
  } | {
    "kind": "invite_link_accept";
    "realm_invite_link_id": string;
  };
  "link_proof"?: {
    "signature_algorithm": "Ed25519";
    "signature": string;
  };
};

/** `message-authoring.schema.json#/$defs/message_authoring_intent` — closed object schema. */
export type MessageAuthoringIntent = {
  "strand_id": string;
  "track_name": "discussion";
  "content": {
    "kind": "plaintext";
    "content": {
      "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
      "body": string;
      "format"?: "plain" | "markdown" | "prosemirror_json";
      "formatted_body"?: string | Record<string, unknown>;
      "parts"?: Array<{
        "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
        "body": string;
        "format"?: "plain" | "markdown" | "prosemirror_json";
        "formatted_body"?: string | Record<string, unknown>;
        "parts"?: Array<{
          "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
          "body": string;
          "format"?: "plain" | "markdown" | "prosemirror_json";
          "formatted_body"?: string | Record<string, unknown>;
          "parts"?: Array<{
            "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
            "body": string;
            "format"?: "plain" | "markdown" | "prosemirror_json";
            "formatted_body"?: string | Record<string, unknown>;
            "parts"?: Array<{
              "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
              "body": string;
              "format"?: "plain" | "markdown" | "prosemirror_json";
              "formatted_body"?: string | Record<string, unknown>;
              "parts"?: Array<{
                "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                "body": string;
                "format"?: "plain" | "markdown" | "prosemirror_json";
                "formatted_body"?: string | Record<string, unknown>;
                "parts"?: Array<{
                  "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                  "body": string;
                  "format"?: "plain" | "markdown" | "prosemirror_json";
                  "formatted_body"?: string | Record<string, unknown>;
                  "parts"?: Array<{
                    "kind": "ak.content.text" | "ak.content.code" | "ak.content.location" | "ak.content.composite" | "ak.content.long_text" | "ak.content.forwarded" | "ak.content.poll" | "ak.content.poll.response" | "ak.content.contact_verification" | "ak.content.image" | "ak.content.video" | "ak.content.audio" | "ak.content.file" | string;
                    "body": string;
                    "format"?: "plain" | "markdown" | "prosemirror_json";
                    "formatted_body"?: string | Record<string, unknown>;
                    "parts"?: Array<{
                      "kind": unknown;
                      "body": string;
                      "format"?: "plain" | "markdown" | "prosemirror_json";
                      "formatted_body"?: string | Record<string, unknown>;
                      "parts"?: Array<{
                        "kind": unknown;
                        "body": unknown;
                        "format"?: unknown;
                        "formatted_body"?: unknown;
                        "parts"?: unknown;
                        "mentions"?: unknown;
                        "audience_mentions"?: unknown;
                        "attachments"?: unknown;
                        "reply_context"?: unknown;
                      }>;
                      "mentions"?: unknown[];
                      "audience_mentions"?: unknown[];
                      "attachments"?: Array<Record<string, unknown>>;
                      "reply_context"?: {
                        "message_ref"?: string;
                        "sender_actor_id"?: unknown;
                        "excerpt"?: string;
                      };
                    }>;
                    "mentions"?: unknown[];
                    "audience_mentions"?: Array<{
                      "kind": "audience_mention";
                      "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                      "mention_text_original"?: string;
                      "resolved_at"?: unknown;
                    }>;
                    "attachments"?: Array<Record<string, unknown>>;
                    "reply_context"?: {
                      "message_ref"?: string;
                      "sender_actor_id"?: {
                        "kind": "account";
                        "account_id": {
                          "principal_id": unknown;
                          "station_id": unknown;
                        };
                      } | {
                        "kind": "service";
                        "service_id": string;
                      } | {
                        "kind": "realm";
                        "realm_actor_id": {
                          "realm_id": unknown;
                          "bot_id": unknown;
                        };
                      } | {
                        "kind": "ghost";
                        "realm_ghost_id": {
                          "realm_id": unknown;
                          "ghost_id": unknown;
                        };
                      };
                      "excerpt"?: string;
                    };
                  }>;
                  "mentions"?: unknown[];
                  "audience_mentions"?: Array<{
                    "kind": "audience_mention";
                    "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                    "mention_text_original"?: string;
                    "resolved_at"?: string;
                  }>;
                  "attachments"?: Array<Record<string, unknown>>;
                  "reply_context"?: {
                    "message_ref"?: string;
                    "sender_actor_id"?: {
                      "kind": "account";
                      "account_id": {
                        "principal_id": string;
                        "station_id": string;
                      };
                    } | {
                      "kind": "service";
                      "service_id": string;
                    } | {
                      "kind": "realm";
                      "realm_actor_id": {
                        "realm_id": string;
                        "bot_id": string;
                      };
                    } | {
                      "kind": "ghost";
                      "realm_ghost_id": {
                        "realm_id": string;
                        "ghost_id": string;
                      };
                    };
                    "excerpt"?: string;
                  };
                }>;
                "mentions"?: unknown[];
                "audience_mentions"?: Array<{
                  "kind": "audience_mention";
                  "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                  "mention_text_original"?: string;
                  "resolved_at"?: string;
                }>;
                "attachments"?: Array<Record<string, unknown>>;
                "reply_context"?: {
                  "message_ref"?: string;
                  "sender_actor_id"?: {
                    "kind": "account";
                    "account_id": {
                      "principal_id": string;
                      "station_id": string;
                    };
                  } | {
                    "kind": "service";
                    "service_id": string;
                  } | {
                    "kind": "realm";
                    "realm_actor_id": {
                      "realm_id": string;
                      "bot_id": string;
                    };
                  } | {
                    "kind": "ghost";
                    "realm_ghost_id": {
                      "realm_id": string;
                      "ghost_id": string;
                    };
                  };
                  "excerpt"?: string;
                };
              }>;
              "mentions"?: unknown[];
              "audience_mentions"?: Array<{
                "kind": "audience_mention";
                "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
                "mention_text_original"?: string;
                "resolved_at"?: string;
              }>;
              "attachments"?: Array<Record<string, unknown>>;
              "reply_context"?: {
                "message_ref"?: string;
                "sender_actor_id"?: {
                  "kind": "account";
                  "account_id": {
                    "principal_id": string;
                    "station_id": string;
                  };
                } | {
                  "kind": "service";
                  "service_id": string;
                } | {
                  "kind": "realm";
                  "realm_actor_id": {
                    "realm_id": string;
                    "bot_id": string;
                  };
                } | {
                  "kind": "ghost";
                  "realm_ghost_id": {
                    "realm_id": string;
                    "ghost_id": string;
                  };
                };
                "excerpt"?: string;
              };
            }>;
            "mentions"?: unknown[];
            "audience_mentions"?: Array<{
              "kind": "audience_mention";
              "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
              "mention_text_original"?: string;
              "resolved_at"?: string;
            }>;
            "attachments"?: Array<Record<string, unknown>>;
            "reply_context"?: {
              "message_ref"?: string;
              "sender_actor_id"?: {
                "kind": "account";
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
              } | {
                "kind": "service";
                "service_id": string;
              } | {
                "kind": "realm";
                "realm_actor_id": {
                  "realm_id": string;
                  "bot_id": string;
                };
              } | {
                "kind": "ghost";
                "realm_ghost_id": {
                  "realm_id": string;
                  "ghost_id": string;
                };
              };
              "excerpt"?: string;
            };
          }>;
          "mentions"?: unknown[];
          "audience_mentions"?: Array<{
            "kind": "audience_mention";
            "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
            "mention_text_original"?: string;
            "resolved_at"?: string;
          }>;
          "attachments"?: Array<Record<string, unknown>>;
          "reply_context"?: {
            "message_ref"?: string;
            "sender_actor_id"?: {
              "kind": "account";
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
            } | {
              "kind": "service";
              "service_id": string;
            } | {
              "kind": "realm";
              "realm_actor_id": {
                "realm_id": string;
                "bot_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            };
            "excerpt"?: string;
          };
        }>;
        "mentions"?: unknown[];
        "audience_mentions"?: Array<{
          "kind": "audience_mention";
          "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
          "mention_text_original"?: string;
          "resolved_at"?: string;
        }>;
        "attachments"?: Array<Record<string, unknown>>;
        "reply_context"?: {
          "message_ref"?: string;
          "sender_actor_id"?: {
            "kind": "account";
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
          } | {
            "kind": "service";
            "service_id": string;
          } | {
            "kind": "realm";
            "realm_actor_id": {
              "realm_id": string;
              "bot_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "excerpt"?: string;
        };
      }>;
      "mentions"?: unknown[];
      "audience_mentions"?: Array<{
        "kind": "audience_mention";
        "audience": "effective_scope_members" | "strand_participants" | "strand_watchers" | "strand_engaged" | "assigned_actors";
        "mention_text_original"?: string;
        "resolved_at"?: string;
      }>;
      "attachments"?: Array<Record<string, unknown>>;
      "reply_context"?: {
        "message_ref"?: string;
        "sender_actor_id"?: {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "excerpt"?: string;
      };
    };
    "metadata"?: {
      "fields"?: Record<string, never>;
      "sidecar_exchange_binding"?: {
        "schema": "ak.schema.sidecar_event_exchange_binding.v1";
        "exchange_handle": string;
        "role": "request" | "user_facing_response" | "internal";
        "request_event_id"?: string;
        "exchange_completed"?: true;
        "coordinator_assignment_event_id"?: string;
        "request_context"?: {
          "source_track_ref"?: {
            "realm_id": string;
            "strand_id": string;
            "track_name": string;
          };
          "source_hlc": string;
          "client_order_key": string;
          "addressed_agent_ids": string[];
          "coordinator_agent_id"?: string;
          "source_event_id"?: string;
        };
      };
      "sidecar_exchange_ref"?: {
        "request_event_id": string;
      };
    };
  } | {
    "kind": "mls";
    "encrypted_content": {
      "version": "1.0";
      "content_type": string;
      "encryption_profile": "ak.encryption.epoch_content_aead.v1";
      "encryption_context": {
        "epoch": string;
        "group_state_event_id": string;
        "routing_context"?: {
          "target_ref": string;
          "routing_tag": string;
        };
        "content_key_salt": string;
        "root_ref": string;
        "key_commitment": string;
      };
      "ciphertext": string;
    };
    "encrypted_metadata"?: {
      "version": "1.0";
      "content_type": string;
      "encryption_profile": "ak.encryption.epoch_content_aead.v1";
      "encryption_context": {
        "epoch": string;
        "group_state_event_id": string;
        "routing_context"?: {
          "target_ref": string;
          "routing_tag": string;
        };
        "content_key_salt": string;
        "root_ref": string;
        "key_commitment": string;
      };
      "ciphertext": string;
    };
    "encryption_context": {
      "encryption_profile": "ak.encryption.epoch_content_aead.v1";
      "effective_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "call_id": string;
      };
      "sender_domain": string;
      "producer": {
        "actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "endpoint": {
          "kind": "device";
          "device_id": string;
        } | {
          "kind": "agent_runtime";
          "verification_method": string;
        };
        "authorization_event_id": string;
        "signature_key_base64url": string;
      };
      "outer_event_digest": string;
    };
  };
  "blob_refs"?: string[];
  "reply_to_id"?: string;
  "sidecar_exchange_ref"?: {
    "request_event_id": string;
  };
  "sidecar_exchange_binding"?: {
    "schema": "ak.schema.sidecar_event_exchange_binding.v1";
    "exchange_handle": string;
    "role": "request" | "user_facing_response" | "internal";
    "request_event_id"?: string;
    "exchange_completed"?: true;
    "coordinator_assignment_event_id"?: string;
    "request_context"?: {
      "source_track_ref"?: {
        "realm_id": string;
        "strand_id": string;
        "track_name": string;
      };
      "source_hlc": string;
      "client_order_key": string;
      "addressed_agent_ids": string[];
      "coordinator_agent_id"?: string;
      "source_event_id"?: string;
    };
  };
};

/** `event-payload.schema.json#/$defs/consent_peer` — closed object schema. */
export type ConsentPeer = {
  "kind": "actor";
  "actor_id": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
};

/** `event-payload.schema.json#/$defs/consent_permission` — closed object schema. */
export type ConsentPermission = {
  "consent_scope": "invite" | "voice_call" | "video_call" | "presence";
  "not_before"?: string;
  "expires_at"?: string;
  "constraints"?: Array<Record<string, unknown>>;
  "evidence_ref"?: string;
  "reason"?: string;
};

/** `event-payload.schema.json#/$defs/consent_replace_payload` — closed object schema. */
export type ConsentReplacePayload = {
  "peer": {
    "kind": "actor";
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
  };
  "expected_commit_id": string | null;
  "permissions": Array<{
    "consent_scope": "invite" | "voice_call" | "video_call" | "presence";
    "not_before"?: string;
    "expires_at"?: string;
    "constraints"?: Array<Record<string, unknown>>;
    "evidence_ref"?: string;
    "reason"?: string;
  }>;
};

/** `event-payload.schema.json#/$defs/strand_patch_payload` — closed object schema. */
export type StrandPatchPayload = {
  "strand_id": string;
  "patch": Record<string, unknown>;
  "expected_synthesis_commit_id"?: string | null;
  "expected_commit_id"?: string;
};

/** `event-payload.schema.json#/$defs/strand_tracks_update_payload` — closed object schema. */
export type StrandTracksUpdatePayload = {
  "strand_id": string;
  "expected_commit_id": string;
  "patch": Record<string, unknown>;
};

/** `event-payload.schema.json#/$defs/actor_profile_update_payload` — closed object schema. */
export type ActorProfileUpdatePayload = {
  "expected_commit_id": string;
  "actor_profile_id": string;
  "patch": Record<string, unknown>;
};

/** `event-payload.schema.json#/$defs/profile_realm_override_payload` — closed object schema. */
export type ProfileRealmOverridePayload = {
  "actor_profile_id": string;
  "patch": Record<string, unknown>;
  "expected_commit_id": string | null;
};

/** `consent-operations.schema.json#/$defs/consent_view` — closed object schema. */
export type ConsentView = {
  "peer": {
    "kind": "actor";
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
  };
  "permission_scopes": Array<"invite" | "voice_call" | "video_call" | "presence">;
  "revision": {
    "commit_id": string;
    "stream_position": number;
  };
  "updated_at": string;
};

/** `consent-operations.schema.json#/$defs/consent_current_read_request_body` — closed object schema. */
export type ConsentCurrentReadRequestBody = {
  "holder_account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "peer": {
    "kind": "actor";
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
  };
  "audience_actor_id": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "nonce": string;
};

/** `consent-operations.schema.json#/$defs/consent_current_read_response_body` — closed object schema. */
export type ConsentCurrentReadResponseBody = {
  "request_digest": string;
  "realm_id": string;
  "governance_generation": string;
  "effective_stream_head": {
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
    "commit_id": string;
  };
  "current": {
    "state": "present";
    "current_state": {
      "selector": {
        "kind": "consent";
        "peer_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "permissions": Array<{
          "consent_scope": "invite" | "voice_call" | "video_call" | "presence";
          "not_before"?: string;
          "expires_at"?: string;
          "constraints"?: Array<Record<string, unknown>>;
          "evidence_ref"?: string;
          "reason"?: string;
        }>;
      };
    };
  } | {
    "state": "never_written";
  };
  "evaluated_at": string;
  "expires_at": string;
  "proof": {
    "verification_method": string;
    "signature": string;
  };
};

/** `identity-resolution.schema.json#/$defs/public_principal_resolution` — closed object schema. */
export type PublicPrincipalResolution = {
  "account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "resolution_projection": {
    "did": string;
    "method_history_head": string;
    "version_id": string;
    "resolution_event_ref": string;
    "updated_at": string;
  };
  "method_history_evidence": {
    "evidence_kind": "webvh_log";
    "boundary": {
      "from_method_history_head": string;
      "from_version_id": string;
      "to_method_history_head": string;
      "to_version_id": string;
    };
    "evidence": {
      "kind": "ak.did.binding_evidence.v1";
      "method": string;
      "document_digest": string;
      "method_proofs": Array<{
        "kind": "webvh_log";
        "history_head": string;
        "witnesses": Array<{
          "witness_did": string;
          "controlling_organization_did": string;
        }>;
        "witness_proofs_digest": string;
      }>;
    };
    "log_entries": Array<Record<string, unknown>>;
    "witness_records": Array<Record<string, unknown>>;
  } | {
    "evidence_kind": "did_web_document";
    "boundary": {
      "from_method_history_head": string;
      "from_version_id": string;
      "to_method_history_head": string;
      "to_version_id": string;
    };
    "evidence": {
      "kind": "ak.did.binding_evidence.v1";
      "method": string;
      "document_digest": string;
      "method_proofs": Array<{
        "kind": "webvh_log";
        "history_head": string;
        "witnesses": Array<{
          "witness_did": string;
          "controlling_organization_did": string;
        }>;
        "witness_proofs_digest": string;
      }>;
    };
  } | {
    "evidence_kind": "did_key_expansion";
    "boundary": {
      "from_method_history_head": string;
      "from_version_id": string;
      "to_method_history_head": string;
      "to_version_id": string;
    };
    "evidence": {
      "kind": "ak.did.binding_evidence.v1";
      "method": string;
      "document_digest": string;
      "method_proofs": Array<{
        "kind": "webvh_log";
        "history_head": string;
        "witnesses": Array<{
          "witness_did": string;
          "controlling_organization_did": string;
        }>;
        "witness_proofs_digest": string;
      }>;
    };
  };
  "projection_attestation": {
    "attestation": {
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "resolution_projection": {
        "did": string;
        "method_history_head": string;
        "version_id": string;
        "resolution_event_ref": string;
        "updated_at": string;
      };
      "method_history_evidence_digest": string;
      "issued_at": string;
      "expires_at": string;
    };
    "proof": {
      "verification_method": string;
      "created_at": string;
      "signature": string;
    };
  };
};

/** `contact-operations.schema.json#/$defs/contact_prestate_response_body` — closed object schema. */
export type ContactPrestateResponseBody = {
  "state": "never_written" | "written_pending" | "active" | "closed";
  "trust_domain": string;
  "peer": {
    "kind": "human";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "agent";
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
  };
  "own_direction_head"?: {
    "revision": number;
    "head_event_id": string;
    "first_contact_round_digest"?: string;
    "current_contact_round_digest"?: string;
  };
  "inbound_pending_request"?: {
    "request_event_id": string;
    "acceptance_receipt_digest": string;
    "peer_contact_round_digest"?: string;
  };
  "active_relationship"?: {
    "first_contact_round_digest": string;
    "current_contact_round_digest": string;
    "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
    "granted_by_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  };
  "closed_fact"?: {
    "closed_at_revision": number;
    "closed_event_id": string;
    "first_contact_round_digest"?: string;
  };
};

/** `contact-operations.schema.json#/$defs/contact_peer` — closed object schema. */
export type ContactPeer = {
  "kind": "human";
  "account_id": {
    "principal_id": string;
    "station_id": string;
  };
} | {
  "kind": "agent";
  "actor_id": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "controller_account_id": {
    "principal_id": string;
    "station_id": string;
  };
};

/** `contact-operations.schema.json#/$defs/contact_view` — closed object schema. */
export type ContactView = {
  "peer": {
    "kind": "human";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "agent";
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
  };
  "state": "pending_outgoing" | "pending_incoming" | "accepted" | "rejected" | "expired" | "tombstoned";
  "request_event_id"?: string;
  "request_message"?: string;
  "response_event_id"?: string;
  "tombstone_event_id"?: string;
  "next_prepare_input"?: {
    "contact_round_digest": string;
    "revision": number;
    "predecessor_event_id": string;
  };
  "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "granted_by_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "bidirectional_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "direct_conversation"?: {
    "realm_id": string;
    "main_strand_id": string;
    "binding_event_id": string;
    "state": "found" | "suspended";
  };
  "contact_agents"?: Array<{
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "display_name"?: string;
    "agent_slug"?: string;
    "avatar_blob_ref"?: string;
    "direct_conversation"?: {
      "realm_id": string;
      "main_strand_id": string;
      "binding_event_id": string;
      "state": "found" | "suspended";
    };
  }>;
  "peer_endpoint"?: {
    "contact_event_id": string;
    "device_id": string;
  };
};

/** `contact-operations.schema.json#/$defs/contact_request_request_body` — closed object schema. */
export type ContactRequestBody = {
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  } & {
    "kind": "ak.contact.requested";
    [key: string]: unknown;
  };
  "introduction_evidence"?: {
    "kind": "locator_ref";
    "principal_locator": {
      "schema": "ak.schema.principal_locator.v1";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "service_resolution": {
        "inline": {
          "service_id": string;
          "service_kind": string;
          "method_history_evidence": {
            "evidence_kind": "webvh_log";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
            "log_entries": Array<Record<string, unknown>>;
            "witness_records": Array<Record<string, unknown>>;
          } | {
            "evidence_kind": "did_web_document";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          } | {
            "evidence_kind": "did_key_expansion";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          };
          "normalized_did_document": {
            "did": string;
            "contexts": Array<string | Record<string, unknown>>;
            "controller_dids": string[];
            "also_known_as": string[];
            "verification_methods": Array<{
              "verification_method": string;
              "controller_did": string;
              "verification_method_suite": string;
              "public_key_material": Record<string, unknown>;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "authentication": Array<{
              "verification_method": string;
            }>;
            "assertion_methods": Array<{
              "verification_method": string;
            }>;
            "key_agreements": Array<{
              "verification_method": string;
            }>;
            "capability_invocations": Array<{
              "verification_method": string;
            }>;
            "capability_delegations": Array<{
              "verification_method": string;
            }>;
            "services": Array<{
              "uri": string;
              "protocol_names": string[];
              "endpoint": unknown;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "metadata": {
              "primary_handle"?: string;
            };
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          };
        };
      } | {
        "resolution_url": string;
      };
      "route_assistance"?: {
        "mirror_hints": Array<{
          "mirror_id": string;
          "service_resolution": {
            "inline": {
              "service_id": string;
              "service_kind": string;
              "method_history_evidence": {
                "evidence_kind": "webvh_log";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
                "log_entries": Array<Record<string, unknown>>;
                "witness_records": Array<Record<string, unknown>>;
              } | {
                "evidence_kind": "did_web_document";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              } | {
                "evidence_kind": "did_key_expansion";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              };
              "normalized_did_document": {
                "did": string;
                "contexts": Array<string | Record<string, unknown>>;
                "controller_dids": string[];
                "also_known_as": string[];
                "verification_methods": Array<{
                  "verification_method": string;
                  "controller_did": string;
                  "verification_method_suite": string;
                  "public_key_material": Record<string, unknown>;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "authentication": Array<{
                  "verification_method": string;
                }>;
                "assertion_methods": Array<{
                  "verification_method": string;
                }>;
                "key_agreements": Array<{
                  "verification_method": string;
                }>;
                "capability_invocations": Array<{
                  "verification_method": string;
                }>;
                "capability_delegations": Array<{
                  "verification_method": string;
                }>;
                "services": Array<{
                  "uri": string;
                  "protocol_names": string[];
                  "endpoint": unknown;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "metadata": {
                  "primary_handle"?: string;
                };
                "extensions": Array<{
                  "name": string;
                  "value": unknown;
                }>;
              };
            };
          } | {
            "resolution_url": string;
          };
        }>;
      };
      "issued_at": string;
      "expires_at": string;
      "locator_ref_digest": string;
      "display_hint"?: {
        "display_name_hint"?: string;
        "avatar_blob_ref"?: string;
      };
      "proofs": Array<{
        "proof_purpose": "recipient_service_acceptance";
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        };
      }>;
    };
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "requester_member_event_id": string;
    "target_member_event_id": string;
  } | {
    "kind": "handle_claim";
    "handle": string;
    "handle_claim": {
      "schema": "ak.schema.handle_claim.v1";
      "claim": {
        "schema": "ak.schema.handle_claim_core.v1";
        "handle": string;
        "handle_aliases": string[];
        "subject_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "issuer_id": string;
        "claim": {
          "kind": "handle_binding";
        } | {
          "kind": "organization_handle";
          "organization_id": string;
        };
        "visibility": "public" | "restricted" | "private";
        "audience": string | null;
        "issued_at": string;
        "expires_at": string | null;
        "source_event_ids": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoker": {
          "role": "issuer";
          "issuer_id": string;
        } | {
          "role": "holder";
          "subject_account_id": {
            "principal_id": string;
            "station_id": string;
          };
        };
        "revoked_at": string;
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "verification_method": string;
        "payload_digest"?: string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "signature": string;
      } & {
        "domain": "ak.handle_claim_status.v1";
        "proof_purpose": "status_attestation";
        [key: string]: unknown;
      };
    };
    "resolved_by"?: string;
    "resolved_at"?: string;
  } | {
    "kind": "same_station";
  } | {
    "kind": "explicit_address";
  };
};

/** `contact-operations.schema.json#/$defs/contact_accept_request_body` — closed object schema. */
export type ContactRespondRequestBody = {
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  } & {
    "kind": "ak.contact.accepted";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_reject_request_body` — closed object schema. */
export type ContactRejectRequestBody = {
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  } & {
    "kind": "ak.contact.rejected";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_tombstone_request_body` — closed object schema. */
export type ContactTombstoneRequestBody = {
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  } & {
    "kind": "ak.contact.tombstone";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_request_response_body` — closed object schema. */
export type ContactRequestResponseBody = {
  "status": "accepted";
  "acceptance_receipt_digest": string;
} | {
  "status": "failed";
  "reason_code": "contact_round_conflict" | "contact_terminal";
};

/** `contact-operations.schema.json#/$defs/contact_respond_response_body` — closed object schema. */
export type ContactRespondResponseBody = {
  "status": "accepted";
  "acceptance_receipt_digest": string;
  "head_event_id": string;
  "revision": number;
} | {
  "status": "failed";
  "reason_code": "contact_round_conflict" | "contact_terminal";
};

/** `contact-operations.schema.json#/$defs/contact_reject_response_body` — closed object schema. */
export type ContactRejectResponseBody = {
  "status": "accepted";
  "acceptance_receipt_digest": string;
} | {
  "status": "failed";
  "reason_code": "contact_round_conflict" | "contact_terminal";
};

/** `contact-operations.schema.json#/$defs/contact_scope_update_response_body` — closed object schema. */
export type ContactScopeUpdateResponseBody = {
  "status": "accepted";
  "head_event_id": string;
  "revision": number;
} | {
  "status": "failed";
  "reason_code": "contact_round_conflict" | "contact_terminal";
};

/** `contact-operations.schema.json#/$defs/contact_tombstone_response_body` — closed object schema. */
export type ContactTombstoneResponseBody = {
  "status": "accepted";
  "head_event_id": string;
  "revision": number;
} | {
  "status": "failed";
  "reason_code": "contact_round_conflict" | "contact_terminal";
};

/** `common-ids.schema.json#/$defs/actor_id` — closed object schema. */
export type ActorId = {
  "kind": "account";
  "account_id": {
    "principal_id": string;
    "station_id": string;
  };
} | {
  "kind": "service";
  "service_id": string;
} | {
  "kind": "realm";
  "realm_actor_id": {
    "realm_id": string;
    "bot_id": string;
  };
} | {
  "kind": "ghost";
  "realm_ghost_id": {
    "realm_id": string;
    "ghost_id": string;
  };
};

/** `common-ids.schema.json#/$defs/account_id` — closed object schema. */
export type AccountId = {
  "principal_id": string;
  "station_id": string;
};

/** `principal-operations.schema.json#/$defs/sidecar_ensure_request_body` — closed object schema. */
export type SidecarEnsureRequestBody = unknown | unknown | {
  "claim_confirmed_agent_keypackages": true;
  [key: string]: unknown;
};

/** `principal-operations.schema.json#/$defs/sidecar_ensure_response_body` — closed object schema. */
export type SidecarEnsureResponseBody = {
  "outcome": "committed" | "duplicate";
  "committed_event_refs": Array<{
    "event_id": string;
    "commit_id": string;
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
  }>;
  "sidecar_view": {
    "sidecar": {
      "id": string;
      "schema": "ak.schema.sidecar.v1";
      "source_realm_id": string;
      "controller_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "state": "active" | "suspended" | "tombstoned";
      "state_changed_at"?: string;
      "created_at": string;
      "updated_at"?: string;
    };
    "mls_context": {
      "mls_group_id": string;
      "epoch": string;
      "genesis_event_id": string;
      "current_controller_device_ready": boolean;
    };
    "access_readiness": "opening" | "key_material_pending" | "epoch_update_required" | "ready" | "failed";
    "effective_endpoints": Array<{
      "agent_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "admission_generation": string;
      "endpoint": {
        "kind": "device";
        "device_id": string;
      } | {
        "kind": "agent_runtime";
        "verification_method": string;
      };
      "authorization_event_id": string;
      "history_floor": number;
    }>;
    "main_strand_id": string;
    "current_permissions"?: Array<{
      "agent_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "controller_join_event_id": string;
      "agent_join_event_id": string;
      "admission_generation": string;
      "permission_commit_id": string | null;
      "reply_allowed": boolean;
      "call_initiate_allowed": boolean;
      "allowed_call_media": {
        "audio_enabled": boolean;
        "video_enabled": boolean;
        "screen_share_enabled": boolean;
      };
      "recording_allowed": boolean;
      "transcription_allowed": boolean;
    }>;
  };
  "claimed_agent_keypackages": Array<{
    "claims": Array<{
      "claim_id": string;
      "keypackage_ref": string;
      "actor_id": {
        "kind": "account";
        [key: string]: unknown;
      } | {
        "kind": "realm";
        [key: string]: unknown;
      };
      "endpoint": {
        "kind": "device";
        "device_id": string;
      } | {
        "kind": "agent_runtime";
        "verification_method": string;
      };
      "authorization_event_id": string;
      "keypackage": string;
      "capabilities": string[];
      "expires_at": string;
      "revocation_status"?: "active" | "expired" | "revoked" | "principal_deactivated" | "device_revoked";
      "last_resort_only"?: boolean;
      "claim_attestation": {
        "issuer_station_id": string;
        "source_station_id": string;
        "claim_request_token": string;
        "request_digest": string;
        "claim_id": string;
        "intended_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          };
          "call_id": string;
        };
        "mls_group_id": string;
        "target_membership_commit_id"?: string;
        "requester_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "actor_id": {
          "kind": "account";
          [key: string]: unknown;
        } | {
          "kind": "realm";
          [key: string]: unknown;
        };
        "endpoint": {
          "kind": "device";
          "device_id": string;
        } | {
          "kind": "agent_runtime";
          "verification_method": string;
        };
        "authorization_event_id": string;
        "keypackage_ref": string;
        "leaf_signature_key_base64url": string;
        "claim_authority_ref"?: string;
        "claimed_at": string;
        "expires_at": string;
        "leaf_allocation_digest"?: string;
        "endpoint_bundle_ref"?: string;
        "signature": {
          "verification_method": string;
          "signature": string;
        };
      };
    }>;
    "claim_receipt": {
      "claim_request_token": string;
      "request_digest": string;
      "claims_digest": string;
      "source_id": string;
      "destination_id": string;
      "claim_authority_ref"?: string;
      "claimed_at": string;
      "expires_at": string;
      "signature": {
        "verification_method": string;
        "signature": string;
      };
    };
    "endpoint_auth_bundles"?: Array<{
      "endpoint_bundle_ref": string;
      "bundle": {
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "did_webvh_control_proof": {
          "evidence_kind": "webvh_log";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
          "log_entries": Array<Record<string, unknown>>;
          "witness_records": Array<Record<string, unknown>>;
        };
        "generation_entries": Array<{
          "certificate": {
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
            "device_generation": number;
            "anchor_device_id": string;
            "anchor_signing_key": string;
            "anchor_hpke_key": string;
            "anchor_algorithms": string[];
            "initial_recovery_policy": {
              "policy_revision": number;
              "policy_digest": string;
              "custody_mode": "self_custodial" | "enterprise_custodial";
              "methods": Array<{
                "kind": "did_root";
              } | {
                "kind": "recovery_unlock";
                "keys": Array<{
                  "verification_method": string;
                  "public_key_multibase": string;
                  "signature_algorithm": "Ed25519";
                  "backup_hpke": {
                    "key_agreement_ref": string;
                    "key_agreement_algorithm": "X25519";
                    "public_key_multibase": string;
                    "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                    "use": "backup_hpke";
                    "not_before": string;
                    "expires_at": string;
                    "revoked_at"?: string;
                  };
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                }>;
              } | {
                "kind": "device_quorum";
                "min_device_count": number;
                "member_ids": string[];
              } | {
                "kind": "trusted_recovery_service";
                "services": Array<{
                  "service_id": string;
                  "audience": string;
                  "authorization_verification_method": string;
                }>;
              }>;
              "cooldown_ms": number;
              "not_before": string;
              "expires_at": string | null;
            };
            "previous_generation_cert_digest": string | null;
            "previous_policy_digest": string | null;
            "issued_at": string;
            "anchor_device_pop_signature": string;
            "authority_proof": {
              "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
              "signer_kids": string[];
              "device_witnesses": Array<Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>>;
              "recovery_service_audience"?: string;
              "signatures": string[];
            };
          };
          "policy_updates": Array<{
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
            "device_generation": number;
            "previous_policy_digest": string;
            "policy": {
              "policy_revision": number;
              "policy_digest": string;
              "custody_mode": "self_custodial" | "enterprise_custodial";
              "methods": Array<{
                "kind": "did_root";
              } | {
                "kind": "recovery_unlock";
                "keys": Array<{
                  "verification_method": string;
                  "public_key_multibase": string;
                  "signature_algorithm": "Ed25519";
                  "backup_hpke": {
                    "key_agreement_ref": string;
                    "key_agreement_algorithm": "X25519";
                    "public_key_multibase": string;
                    "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                    "use": "backup_hpke";
                    "not_before": string;
                    "expires_at": string;
                    "revoked_at"?: string;
                  };
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                }>;
              } | {
                "kind": "device_quorum";
                "min_device_count": number;
                "member_ids": string[];
              } | {
                "kind": "trusted_recovery_service";
                "services": Array<{
                  "service_id": string;
                  "audience": string;
                  "authorization_verification_method": string;
                }>;
              }>;
              "cooldown_ms": number;
              "not_before": string;
              "expires_at": string | null;
            };
            "authority_proof": {
              "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
              "signer_kids": string[];
              "device_witnesses": Array<Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>>;
              "recovery_service_audience"?: string;
              "signatures": string[];
            };
            "republication_device_approval"?: {
              "approver_device_id": string;
              "capability_path": Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>;
              "signature": string;
            };
          }>;
        }>;
        "capability_certificates": Array<{
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_generation": number;
          "delegation_depth": 1 | 2;
          "issuer_device_id": string;
          "endpoint_subject": {
            "kind": "human_device";
            "device_id": string;
            "signing_key": string;
            "hpke_key": string;
            "algorithms": string[];
          } | {
            "kind": "owned_agent_runtime";
            "agent_id": string;
            "key_id": string;
            "verification_method": string;
            "signing_key": string;
            "agent_key_scope_digest": string;
          } | {
            "kind": "ephemeral_session";
            "session_endpoint_digest": string;
            "signing_key": string;
            "allowed_scopes": string[];
          };
          "candidate_issued_at": string;
          "not_before": string;
          "expires_at": string;
          "candidate_pop_signature": string;
          "issuer_signature": string;
        }>;
        "service_resolutions"?: Array<{
          "service_id": string;
          "service_kind": string;
          "method_history_evidence": {
            "evidence_kind": "webvh_log";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
            "log_entries": Array<Record<string, unknown>>;
            "witness_records": Array<Record<string, unknown>>;
          } | {
            "evidence_kind": "did_web_document";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          } | {
            "evidence_kind": "did_key_expansion";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          };
          "normalized_did_document": {
            "did": string;
            "contexts": Array<string | Record<string, unknown>>;
            "controller_dids": string[];
            "also_known_as": string[];
            "verification_methods": Array<{
              "verification_method": string;
              "controller_did": string;
              "verification_method_suite": string;
              "public_key_material": Record<string, unknown>;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "authentication": Array<{
              "verification_method": string;
            }>;
            "assertion_methods": Array<{
              "verification_method": string;
            }>;
            "key_agreements": Array<{
              "verification_method": string;
            }>;
            "capability_invocations": Array<{
              "verification_method": string;
            }>;
            "capability_delegations": Array<{
              "verification_method": string;
            }>;
            "services": Array<{
              "uri": string;
              "protocol_names": string[];
              "endpoint": unknown;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "metadata": {
              "primary_handle"?: string;
            };
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          };
        }>;
      };
    }>;
  }>;
} | {
  "outcome": "existing";
  "sidecar_view": {
    "sidecar": {
      "id": string;
      "schema": "ak.schema.sidecar.v1";
      "source_realm_id": string;
      "controller_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "state": "active" | "suspended" | "tombstoned";
      "state_changed_at"?: string;
      "created_at": string;
      "updated_at"?: string;
    };
    "mls_context": {
      "mls_group_id": string;
      "epoch": string;
      "genesis_event_id": string;
      "current_controller_device_ready": boolean;
    };
    "access_readiness": "opening" | "key_material_pending" | "epoch_update_required" | "ready" | "failed";
    "effective_endpoints": Array<{
      "agent_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "admission_generation": string;
      "endpoint": {
        "kind": "device";
        "device_id": string;
      } | {
        "kind": "agent_runtime";
        "verification_method": string;
      };
      "authorization_event_id": string;
      "history_floor": number;
    }>;
    "main_strand_id": string;
    "current_permissions"?: Array<{
      "agent_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "controller_join_event_id": string;
      "agent_join_event_id": string;
      "admission_generation": string;
      "permission_commit_id": string | null;
      "reply_allowed": boolean;
      "call_initiate_allowed": boolean;
      "allowed_call_media": {
        "audio_enabled": boolean;
        "video_enabled": boolean;
        "screen_share_enabled": boolean;
      };
      "recording_allowed": boolean;
      "transcription_allowed": boolean;
    }>;
  };
  "claimed_agent_keypackages": Array<{
    "claims": Array<{
      "claim_id": string;
      "keypackage_ref": string;
      "actor_id": {
        "kind": "account";
        [key: string]: unknown;
      } | {
        "kind": "realm";
        [key: string]: unknown;
      };
      "endpoint": {
        "kind": "device";
        "device_id": string;
      } | {
        "kind": "agent_runtime";
        "verification_method": string;
      };
      "authorization_event_id": string;
      "keypackage": string;
      "capabilities": string[];
      "expires_at": string;
      "revocation_status"?: "active" | "expired" | "revoked" | "principal_deactivated" | "device_revoked";
      "last_resort_only"?: boolean;
      "claim_attestation": {
        "issuer_station_id": string;
        "source_station_id": string;
        "claim_request_token": string;
        "request_digest": string;
        "claim_id": string;
        "intended_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          };
          "call_id": string;
        };
        "mls_group_id": string;
        "target_membership_commit_id"?: string;
        "requester_actor_id": {
          "kind": "account";
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
        } | {
          "kind": "service";
          "service_id": string;
        } | {
          "kind": "realm";
          "realm_actor_id": {
            "realm_id": string;
            "bot_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "actor_id": {
          "kind": "account";
          [key: string]: unknown;
        } | {
          "kind": "realm";
          [key: string]: unknown;
        };
        "endpoint": {
          "kind": "device";
          "device_id": string;
        } | {
          "kind": "agent_runtime";
          "verification_method": string;
        };
        "authorization_event_id": string;
        "keypackage_ref": string;
        "leaf_signature_key_base64url": string;
        "claim_authority_ref"?: string;
        "claimed_at": string;
        "expires_at": string;
        "leaf_allocation_digest"?: string;
        "endpoint_bundle_ref"?: string;
        "signature": {
          "verification_method": string;
          "signature": string;
        };
      };
    }>;
    "claim_receipt": {
      "claim_request_token": string;
      "request_digest": string;
      "claims_digest": string;
      "source_id": string;
      "destination_id": string;
      "claim_authority_ref"?: string;
      "claimed_at": string;
      "expires_at": string;
      "signature": {
        "verification_method": string;
        "signature": string;
      };
    };
    "endpoint_auth_bundles"?: Array<{
      "endpoint_bundle_ref": string;
      "bundle": {
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "did_webvh_control_proof": {
          "evidence_kind": "webvh_log";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
          "log_entries": Array<Record<string, unknown>>;
          "witness_records": Array<Record<string, unknown>>;
        };
        "generation_entries": Array<{
          "certificate": {
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
            "device_generation": number;
            "anchor_device_id": string;
            "anchor_signing_key": string;
            "anchor_hpke_key": string;
            "anchor_algorithms": string[];
            "initial_recovery_policy": {
              "policy_revision": number;
              "policy_digest": string;
              "custody_mode": "self_custodial" | "enterprise_custodial";
              "methods": Array<{
                "kind": "did_root";
              } | {
                "kind": "recovery_unlock";
                "keys": Array<{
                  "verification_method": string;
                  "public_key_multibase": string;
                  "signature_algorithm": "Ed25519";
                  "backup_hpke": {
                    "key_agreement_ref": string;
                    "key_agreement_algorithm": "X25519";
                    "public_key_multibase": string;
                    "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                    "use": "backup_hpke";
                    "not_before": string;
                    "expires_at": string;
                    "revoked_at"?: string;
                  };
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                }>;
              } | {
                "kind": "device_quorum";
                "min_device_count": number;
                "member_ids": string[];
              } | {
                "kind": "trusted_recovery_service";
                "services": Array<{
                  "service_id": string;
                  "audience": string;
                  "authorization_verification_method": string;
                }>;
              }>;
              "cooldown_ms": number;
              "not_before": string;
              "expires_at": string | null;
            };
            "previous_generation_cert_digest": string | null;
            "previous_policy_digest": string | null;
            "issued_at": string;
            "anchor_device_pop_signature": string;
            "authority_proof": {
              "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
              "signer_kids": string[];
              "device_witnesses": Array<Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>>;
              "recovery_service_audience"?: string;
              "signatures": string[];
            };
          };
          "policy_updates": Array<{
            "account_id": {
              "principal_id": string;
              "station_id": string;
            };
            "device_generation": number;
            "previous_policy_digest": string;
            "policy": {
              "policy_revision": number;
              "policy_digest": string;
              "custody_mode": "self_custodial" | "enterprise_custodial";
              "methods": Array<{
                "kind": "did_root";
              } | {
                "kind": "recovery_unlock";
                "keys": Array<{
                  "verification_method": string;
                  "public_key_multibase": string;
                  "signature_algorithm": "Ed25519";
                  "backup_hpke": {
                    "key_agreement_ref": string;
                    "key_agreement_algorithm": "X25519";
                    "public_key_multibase": string;
                    "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                    "use": "backup_hpke";
                    "not_before": string;
                    "expires_at": string;
                    "revoked_at"?: string;
                  };
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                }>;
              } | {
                "kind": "device_quorum";
                "min_device_count": number;
                "member_ids": string[];
              } | {
                "kind": "trusted_recovery_service";
                "services": Array<{
                  "service_id": string;
                  "audience": string;
                  "authorization_verification_method": string;
                }>;
              }>;
              "cooldown_ms": number;
              "not_before": string;
              "expires_at": string | null;
            };
            "authority_proof": {
              "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
              "signer_kids": string[];
              "device_witnesses": Array<Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>>;
              "recovery_service_audience"?: string;
              "signatures": string[];
            };
            "republication_device_approval"?: {
              "approver_device_id": string;
              "capability_path": Array<{
                "account_id": {
                  "principal_id": string;
                  "station_id": string;
                };
                "device_generation": number;
                "delegation_depth": 1 | 2;
                "issuer_device_id": string;
                "endpoint_subject": {
                  "kind": "human_device";
                  "device_id": string;
                  "signing_key": string;
                  "hpke_key": string;
                  "algorithms": string[];
                } | {
                  "kind": "owned_agent_runtime";
                  "agent_id": string;
                  "key_id": string;
                  "verification_method": string;
                  "signing_key": string;
                  "agent_key_scope_digest": string;
                } | {
                  "kind": "ephemeral_session";
                  "session_endpoint_digest": string;
                  "signing_key": string;
                  "allowed_scopes": string[];
                };
                "candidate_issued_at": string;
                "not_before": string;
                "expires_at": string;
                "candidate_pop_signature": string;
                "issuer_signature": string;
              }>;
              "signature": string;
            };
          }>;
        }>;
        "capability_certificates": Array<{
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_generation": number;
          "delegation_depth": 1 | 2;
          "issuer_device_id": string;
          "endpoint_subject": {
            "kind": "human_device";
            "device_id": string;
            "signing_key": string;
            "hpke_key": string;
            "algorithms": string[];
          } | {
            "kind": "owned_agent_runtime";
            "agent_id": string;
            "key_id": string;
            "verification_method": string;
            "signing_key": string;
            "agent_key_scope_digest": string;
          } | {
            "kind": "ephemeral_session";
            "session_endpoint_digest": string;
            "signing_key": string;
            "allowed_scopes": string[];
          };
          "candidate_issued_at": string;
          "not_before": string;
          "expires_at": string;
          "candidate_pop_signature": string;
          "issuer_signature": string;
        }>;
        "service_resolutions"?: Array<{
          "service_id": string;
          "service_kind": string;
          "method_history_evidence": {
            "evidence_kind": "webvh_log";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
            "log_entries": Array<Record<string, unknown>>;
            "witness_records": Array<Record<string, unknown>>;
          } | {
            "evidence_kind": "did_web_document";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          } | {
            "evidence_kind": "did_key_expansion";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          };
          "normalized_did_document": {
            "did": string;
            "contexts": Array<string | Record<string, unknown>>;
            "controller_dids": string[];
            "also_known_as": string[];
            "verification_methods": Array<{
              "verification_method": string;
              "controller_did": string;
              "verification_method_suite": string;
              "public_key_material": Record<string, unknown>;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "authentication": Array<{
              "verification_method": string;
            }>;
            "assertion_methods": Array<{
              "verification_method": string;
            }>;
            "key_agreements": Array<{
              "verification_method": string;
            }>;
            "capability_invocations": Array<{
              "verification_method": string;
            }>;
            "capability_delegations": Array<{
              "verification_method": string;
            }>;
            "services": Array<{
              "uri": string;
              "protocol_names": string[];
              "endpoint": unknown;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "metadata": {
              "primary_handle"?: string;
            };
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          };
        }>;
      };
    }>;
  }>;
};

/** `event-payload.schema.json#/$defs/agent_participation_set_payload` — closed object schema. */
export type AgentParticipationSetPayload = {
  "agent_id": string;
  "target_scope": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "strand";
    "realm_id": string;
    "strand_id": string;
  };
  "selection": {
    "message_creation_allowed": boolean;
    "reaction_addition_allowed": boolean;
    "reaction_removal_allowed": boolean;
    "third_party_mention_delivery_allowed": boolean;
    "acting_on_behalf_allowed": boolean;
  };
  "expected_server_revision": string;
};

/** `agent-operations.schema.json#/$defs/agent_participation_response_body` — closed object schema. */
export type AgentParticipationResponseBody = {
  "agent_id": string;
  "participation_entries": Array<{
    "target_scope": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "strand";
      "realm_id": string;
      "strand_id": string;
    };
    "selection": {
      "message_creation_allowed": boolean;
      "reaction_addition_allowed": boolean;
      "reaction_removal_allowed": boolean;
      "third_party_mention_delivery_allowed": boolean;
      "acting_on_behalf_allowed": boolean;
    };
    "revision": string;
    "next_replace_input"?: {
      "expected_server_revision": string;
    };
  }>;
  "next_cursor"?: string;
  "has_more": boolean;
};

/** `service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitResponseBody` — closed object schema. */
export type ActorPrivateEventSubmitResponseBody = {
  "event_kind": "ak.device.push_route";
  "accepted_event_id": string;
  "revision": string;
} | {
  "event_kind": "ak.agent.action_reject" | "ak.agent.action_request";
  "accepted_event_id": string;
} | {
  "event_kind": "ak.account_data.set";
  "accepted_event_id": string;
  "revision": string;
  "updated_at": string;
} | {
  "event_kind": "ak.read_cursor.advance";
  "accepted_event_id": string;
  "marker": {
    "realm_id": string;
    "endpoint": {
      "kind": "device";
      "device_id": string;
    } | {
      "kind": "agent_runtime";
      "verification_method": string;
    };
    "read_scope": {
      "kind": "realm" | "space" | "strand" | "thread";
      "container_ref"?: string;
      "track_name"?: string;
    };
    "position": {
      "event_id": string;
      "hlc": string;
    };
    "winner_sequence": string;
    "updated_at": string;
  };
} | {
  "event_kind": "ak.agent.participation.set";
  "accepted_event_id": string;
  "revision": string;
};

/** `agent-operations.schema.json#/$defs/sidecar_view` — closed object schema. */
export type SidecarView = {
  "sidecar": {
    "id": string;
    "schema": "ak.schema.sidecar.v1";
    "source_realm_id": string;
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "state": "active" | "suspended" | "tombstoned";
    "state_changed_at"?: string;
    "created_at": string;
    "updated_at"?: string;
  };
  "mls_context": {
    "mls_group_id": string;
    "epoch": string;
    "genesis_event_id": string;
    "current_controller_device_ready": boolean;
  };
  "access_readiness": "opening" | "key_material_pending" | "epoch_update_required" | "ready" | "failed";
  "effective_endpoints": Array<{
    "agent_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "admission_generation": string;
    "endpoint": {
      "kind": "device";
      "device_id": string;
    } | {
      "kind": "agent_runtime";
      "verification_method": string;
    };
    "authorization_event_id": string;
    "history_floor": number;
  }>;
  "main_strand_id": string;
  "current_permissions"?: Array<{
    "agent_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_join_event_id": string;
    "agent_join_event_id": string;
    "admission_generation": string;
    "permission_commit_id": string | null;
    "reply_allowed": boolean;
    "call_initiate_allowed": boolean;
    "allowed_call_media": {
      "audio_enabled": boolean;
      "video_enabled": boolean;
      "screen_share_enabled": boolean;
    };
    "recording_allowed": boolean;
    "transcription_allowed": boolean;
  }>;
};

/** `sidecar-exchange-projection.schema.json` — closed object schema. */
export type SidecarExchangeProjection = {
  "schema": "ak.schema.sidecar_exchange_projection.v1";
  "realm_id": string;
  "controller_account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "exchange_handle": string;
  "source_track_ref"?: {
    "realm_id": string;
    "strand_id": string;
    "track_name": string;
  };
  "source_event_id"?: string;
  "source_hlc": string;
  "client_order_key": string;
  "addressed_agent_ids": string[];
  "coordinator_agent_id": string;
  "coordinator_assignment_event_id": string;
  "participating_agent_ids": string[];
  "private_request_event_id": string;
  "user_facing_response_event_ids": string[];
  "status": "delivered" | "responding" | "complete" | "failed";
  "failure_reason_code"?: string;
  "terminal_event_id"?: string;
  "folded_checkpoint": {
    "event_ids": string[];
    "event_set_digest": string;
    "max_hlc": string;
  };
  "strand_id": string;
};

/** `invite.schema.json` — closed object schema. */
export type InviteObject = {
  "id": string;
  "schema": "ak.schema.invite.v1";
  "realm_id": string;
  "inviter_account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "invitee_account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "introduction_evidence_digest": string;
  "state": "pending" | "accepted" | "rejected" | "revoked" | "expired";
  "expires_at": string;
  "created_at": string;
  "updated_by"?: {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "updated_at"?: string;
};

/** `event-payload.schema.json#/$defs/membership_payload` — closed object schema. */
export type MembershipPayload = {
  "realm_id"?: string;
  "strand_id"?: string;
  "member_actor_id": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "membership": "join" | "knock" | "leave" | "ban";
  "gate_proofs"?: Array<{
    "gate_key": string;
    "kind": "challenge_response" | "claim_required";
    "realm_id": string;
    "applicant_actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "policy_digest": string;
    "challenge_kind"?: "captcha" | "pow" | "attested_human" | "idp_oidc";
    "challenge_token"?: string;
    "issuer_id"?: string;
    "claims"?: string[];
    "created_at": string;
    "proofs": Array<{
      "verification_method": string;
      "payload_digest"?: string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
      "signature": string;
    }>;
  }>;
  "reason"?: string;
  "membership_cause"?: "controller_membership_ended";
  "agent_controller_binding"?: {
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_membership_generation_event_id": string;
    "controller_terminal_event_id"?: string;
  };
  "invite_ref"?: string;
  "cleanup"?: {
    "expected_commit_id": string;
  };
};

/** `realm.schema.json` — closed object schema. */
export type RealmObject = {
  "id"?: string;
  "schema": "ak.schema.realm.v1";
  "purpose": "collaboration" | "direct_conversation" | "principal_control" | "agent_control" | "sidecar";
  "title": string;
  "summary"?: string;
  "security_class"?: "standard" | "high_assurance";
  "trust_domain": string;
  "historical_predecessor_ref"?: {
    "predecessor_realm_id": string;
    "frozen_at_commit_id": string;
    "predecessor_snapshot_id"?: string;
  };
  "owning_organization_ids"?: string[];
  "schema_refs": string[];
  "fields"?: Record<string, unknown>;
  "policy_id"?: string;
  "preview_policy_id"?: string;
  "default_strand_id"?: string;
  "default_discoverability": "public" | "listed" | "restricted" | "unlisted" | "invite_only" | "secret";
  "default_join_rule": "public" | "invite" | "knock" | "restricted" | "knock_restricted" | "closed";
  "history_access": "since_join" | "all_history_for_current_members";
  "encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1";
  "governance_station_id": string;
  "agent_participation"?: {
    "agent": {
      "message_creation_allowed": boolean;
      "reaction_addition_allowed": boolean;
      "reaction_removal_allowed": boolean;
      "third_party_mention_delivery_allowed": boolean;
      "acting_on_behalf_allowed": boolean;
    };
  };
  "federation_policy"?: "open" | "restricted" | "closed" | "quarantine";
  "max_authority_lifetime_ms"?: number;
  "retention_policy_id"?: string;
  "avatar_blob_ref"?: string;
  "created_by": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "created_at": string;
  "updated_by"?: {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "updated_at"?: string;
};

/** `realm-genesis.schema.json` — closed object schema. */
export type RealmGenesisObject = {
  "schema": "ak.schema.realm_genesis.v1";
  "purpose": "collaboration" | "direct_conversation" | "principal_control" | "agent_control" | "sidecar";
  "genesis_salt": string;
  "founding_device_descriptor"?: {
    "descriptor_version": 1;
    "device_id": string;
    "device_public_key_did": string;
    "device_key_algorithm": "Ed25519";
    "device_key_purpose": "event_signing_and_mls_identity";
    "hpke_key": string;
    "hpke_key_algorithm": "X25519";
    "algorithms": string[];
    "founding_authorize_payload_digest": string;
  };
  "initial_resolution"?: {
    "did": string;
    "method_history_head": string;
    "version_id": string;
  };
  "trust_domain": string;
  "security_class": "standard" | "high_assurance";
  "governance_station_id": string;
  "initial_join_rule": "public" | "invite" | "knock" | "restricted" | "knock_restricted" | "closed";
  "initial_history_access": "since_join" | "all_history_for_current_members";
  "initial_encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1";
  "initial_discoverability": "public" | "listed" | "restricted" | "unlisted" | "invite_only" | "secret";
  "source_realm_id"?: string;
  "historical_predecessor_ref"?: {
    "predecessor_realm_id": string;
    "frozen_at_commit_id": string;
    "predecessor_snapshot_id"?: string;
  };
};

/** `space.schema.json` — closed object schema. */
export type SpaceObject = unknown | {
  "fields"?: Record<string, unknown>;
  [key: string]: unknown;
} | {
  "state": "tombstoned";
  [key: string]: unknown;
};

/** `capability-grant.schema.json` — closed object schema. */
export type CapabilityGrantObject = {
  "id": string;
  "schema": "ak.schema.capability.v1";
  "realm_id"?: string;
  "issuer_actor_id": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "subject": {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  } | {
    "kind": "condition";
    "required_claims": unknown[];
  };
  "actions": Array<"ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.join" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.pause" | "ak.agent.provision_identity" | "ak.agent.publish" | "ak.agent.replace_participation" | "ak.agent.resume" | "ak.applet.bot.provision" | "ak.applet.bridge_error" | "ak.applet.configure" | "ak.applet.join" | "ak.applet.publish" | "ak.audit.accessed" | "ak.call.join" | "ak.call.moderate" | "ak.call.record" | "ak.call.screen_share" | "ak.call.signal.send" | "ak.call.transcribe" | "ak.capability.grant" | "ak.capability.revoke" | "ak.contact.scope.update" | "ak.event.read" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.member.leave.own" | "ak.member.rejoin.own" | "ak.message.create" | "ak.message.mention.broadcast" | "ak.message.redact" | "ak.message.redact.own" | "ak.message.revise" | "ak.message.revise.own" | "ak.message.stream.send" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.object.archive" | "ak.object.read" | "ak.object.read_content" | "ak.object.read_history" | "ak.object.read_metadata" | "ak.object.restore" | "ak.object.stage.set" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.manage" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.reaction.remove.others" | "ak.read_cursor.advance" | "ak.realm.actor.audit" | "ak.realm.actor.manage" | "ak.realm.actor.update" | "ak.realm.admin" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.create" | "ak.realm.default_strand.set" | "ak.realm.discover" | "ak.realm.freeze" | "ak.realm.ghost.audit" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.resolve" | "ak.realm.ghost.status.set" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.member_origin.read" | "ak.realm.notification.audit" | "ak.realm.owner" | "ak.realm.plaintext_visible_services" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.search_policy" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.receipt.broadcast" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.ensure" | "ak.sidecar.exchange.control" | "ak.sidecar.write" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.read" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set" | "ak.typing.broadcast">;
  "resources": Array<{
    "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
    "realm_id"?: string;
    "space_id"?: string;
    "object_kind"?: string;
    "object_ref"?: string;
    "strand_id"?: string;
    "message_id"?: string;
    "relation_kind"?: string;
    "relation_id"?: string;
    "event_id"?: string;
    "actor_id"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "schema_ref"?: string;
    "policy_id"?: string;
    "invite_id"?: string;
    "blob_ref"?: string;
    "realm_ghost_id"?: {
      "realm_id": string;
      "ghost_id": string;
    };
  }>;
  "constraints"?: Array<{
    "constraint_key"?: string;
    "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
    "effect": "allow" | "deny" | "quarantine" | "require_review";
    "constraint_subkind"?: "claim" | "approval" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
    "applies_to_actions"?: string[];
    "not_before"?: string;
    "expires_at"?: string;
    "recurrence"?: {
      "frequency"?: "daily" | "weekly" | "monthly" | "custom";
      "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
      "window_start"?: string;
      "window_end"?: string;
      "timezone"?: string;
    };
    "max_duration_ms"?: number;
    "max_session_duration_ms"?: number;
    "message_edit_window_ms"?: number;
    "message_redact_window_ms"?: number;
    "redact_after_window_allowed"?: boolean;
    "condition"?: {
      "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
    };
    "allowed_write_fields"?: string[];
    "denied_write_fields"?: string[];
    "allowed_read_fields"?: string[];
    "denied_read_fields"?: string[];
    "sensitive_fields"?: string[];
    "sensitive_handling"?: "redact" | "hash" | "omit";
    "allowed_object_kinds"?: string[];
    "denied_object_kinds"?: string[];
    "allowed_space_kinds"?: string[];
    "denied_space_kinds"?: string[];
    "allowed_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
    "denied_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
    "allowed_strand_ids"?: string[];
    "denied_strand_ids"?: string[];
    "allowed_space_ids"?: string[];
    "denied_space_ids"?: string[];
    "allowed_session_chain_handles"?: string[];
    "allowed_relation_kinds"?: string[];
    "allowed_from_container_refs"?: string[];
    "allowed_to_container_refs"?: string[];
    "active_strand_count_override_allowed"?: boolean;
    "allowed_tracks"?: string[];
    "denied_tracks"?: string[];
    "blob_presign_scope"?: {
      "allowed_purposes": Array<"media_inline" | "thumbnail" | "download">;
      "blob_ref_pattern"?: string;
      "realm_ids"?: string[];
    };
    "allowed_data_labels"?: string[];
    "allowed_endpoints"?: string[];
    "max_authority_depth"?: number;
    "authority_regrant_allowed"?: boolean;
    "applet_id"?: string;
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "registration_epoch"?: string;
    "ghost_external_namespace"?: {
      "protocol": string;
      "external_instance_id": string;
    };
    "blob_max_bytes"?: number;
    "blob_presign_max_ttl_ms"?: number;
    "max_total_blob_bytes"?: number;
    "max_artifact_bytes"?: number;
    "max_operation_count"?: number;
    "period_ms"?: number;
    "burst_operation_count"?: number;
    "constraint_scope"?: "per_actor" | "per_space" | "per_realm" | "global";
    "max_resource_count"?: number;
    "resource_kind"?: string;
    "approval_required"?: boolean;
    "approval_principal_ids"?: string[];
    "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
    "timeout_ms"?: number;
    "approval_threshold"?: "majority" | "unanimous" | number;
    "required_claims"?: unknown[];
    "trusted_claim_issuer_ids"?: string[];
    "claim_refresh_required"?: boolean;
    "claim_max_age_ms"?: number;
    "allowed_history_access_values"?: Array<"since_join" | "all_history_for_current_members">;
    "redacted_history_allowed"?: boolean;
    "encryption_required"?: boolean;
    "min_encryption_level"?: "none" | "mls_rfc9420" | "external";
    "plaintext_fallback_allowed"?: boolean;
    "audit_trail_required"?: boolean;
    "key_rotation_period_ms"?: number;
    "max_key_age_ms"?: number;
    "key_backup_required"?: boolean;
    "approved_key_issuer_ids"?: string[];
    "allowed_managed_actor_roles"?: "bot"[];
    "grantee_join_commit_id"?: string;
    "allowed_channel_bindings"?: Array<{
      "protocol": string;
      "external_instance_id": string;
      "external_location_id": string;
      "strand_id": string;
    }>;
    "ghost_lookup_namespaces"?: Array<{
      "protocol": string;
      "external_instance_id": string;
    }>;
  }>;
  "status": "active" | "revoked" | "relinquished";
  "issuer_authority_refs": Array<{
    "kind": "grant";
    "grant_id": string;
  } | {
    "kind": "realm_root";
    "realm_id": string;
    "authority_event_id": string;
    "authority_generation": string;
  } | {
    "kind": "owned_agent";
    "realm_id": string;
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_join_event_id": string;
    "agent_join_event_id": string;
  }>;
  "authority_depth": number;
  "authority_root_ref": {
    "kind": "realm_root";
    "realm_id": string;
    "authority_event_id": string;
    "authority_generation": string;
  } | {
    "kind": "owned_agent";
    "realm_id": string;
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_join_event_id": string;
    "agent_join_event_id": string;
  };
  "issued_at": string;
  "updated_by"?: {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "updated_at"?: string;
  "revoked_by"?: {
    "kind": "account";
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  } | {
    "kind": "service";
    "service_id": string;
  } | {
    "kind": "realm";
    "realm_actor_id": {
      "realm_id": string;
      "bot_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "revoked_at"?: string;
};

/** `event-payload.schema.json#/$defs/capability_grant_payload` — closed object schema. */
export type CapabilityGrantPayload = {
  "grant": {
    "schema": "ak.schema.capability.v1";
    "realm_id"?: string;
    "issuer_actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "subject": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    } | {
      "kind": "condition";
      "required_claims": unknown[];
    };
    "actions": Array<"ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.join" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.pause" | "ak.agent.provision_identity" | "ak.agent.publish" | "ak.agent.replace_participation" | "ak.agent.resume" | "ak.applet.bot.provision" | "ak.applet.bridge_error" | "ak.applet.configure" | "ak.applet.join" | "ak.applet.publish" | "ak.audit.accessed" | "ak.call.join" | "ak.call.moderate" | "ak.call.record" | "ak.call.screen_share" | "ak.call.signal.send" | "ak.call.transcribe" | "ak.capability.grant" | "ak.capability.revoke" | "ak.contact.scope.update" | "ak.event.read" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.member.leave.own" | "ak.member.rejoin.own" | "ak.message.create" | "ak.message.mention.broadcast" | "ak.message.redact" | "ak.message.redact.own" | "ak.message.revise" | "ak.message.revise.own" | "ak.message.stream.send" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.object.archive" | "ak.object.read" | "ak.object.read_content" | "ak.object.read_history" | "ak.object.read_metadata" | "ak.object.restore" | "ak.object.stage.set" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.manage" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.reaction.remove.others" | "ak.read_cursor.advance" | "ak.realm.actor.audit" | "ak.realm.actor.manage" | "ak.realm.actor.update" | "ak.realm.admin" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.create" | "ak.realm.default_strand.set" | "ak.realm.discover" | "ak.realm.freeze" | "ak.realm.ghost.audit" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.resolve" | "ak.realm.ghost.status.set" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.member_origin.read" | "ak.realm.notification.audit" | "ak.realm.owner" | "ak.realm.plaintext_visible_services" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.search_policy" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.receipt.broadcast" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.ensure" | "ak.sidecar.exchange.control" | "ak.sidecar.write" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.read" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set" | "ak.typing.broadcast">;
    "resources": Array<{
      "kind": "realm" | "space" | "strand" | "message" | "object" | "relation" | "event" | "actor" | "schema" | "policy" | "invite" | "read_cursor" | "blob" | "*" | "realm_actor" | "realm_ghost";
      "realm_id"?: string;
      "space_id"?: string;
      "object_kind"?: string;
      "object_ref"?: string;
      "strand_id"?: string;
      "message_id"?: string;
      "relation_kind"?: string;
      "relation_id"?: string;
      "event_id"?: string;
      "actor_id"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "schema_ref"?: string;
      "policy_id"?: string;
      "invite_id"?: string;
      "blob_ref"?: string;
      "realm_ghost_id"?: {
        "realm_id": string;
        "ghost_id": string;
      };
    }>;
    "constraints"?: Array<{
      "constraint_key"?: string;
      "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
      "effect": "allow" | "deny" | "quarantine" | "require_review";
      "constraint_subkind"?: "claim" | "approval" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
      "applies_to_actions"?: string[];
      "not_before"?: string;
      "expires_at"?: string;
      "recurrence"?: {
        "frequency"?: "daily" | "weekly" | "monthly" | "custom";
        "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
        "window_start"?: string;
        "window_end"?: string;
        "timezone"?: string;
      };
      "max_duration_ms"?: number;
      "max_session_duration_ms"?: number;
      "message_edit_window_ms"?: number;
      "message_redact_window_ms"?: number;
      "redact_after_window_allowed"?: boolean;
      "condition"?: {
        "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
      };
      "allowed_write_fields"?: string[];
      "denied_write_fields"?: string[];
      "allowed_read_fields"?: string[];
      "denied_read_fields"?: string[];
      "sensitive_fields"?: string[];
      "sensitive_handling"?: "redact" | "hash" | "omit";
      "allowed_object_kinds"?: string[];
      "denied_object_kinds"?: string[];
      "allowed_space_kinds"?: string[];
      "denied_space_kinds"?: string[];
      "allowed_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
      "denied_facets"?: Array<"container" | "replyable" | "schedulable" | "assignable" | "stateful" | "rankable" | "reviewable" | "notifiable" | "documentable" | "renderable">;
      "allowed_strand_ids"?: string[];
      "denied_strand_ids"?: string[];
      "allowed_space_ids"?: string[];
      "denied_space_ids"?: string[];
      "allowed_session_chain_handles"?: string[];
      "allowed_relation_kinds"?: string[];
      "allowed_from_container_refs"?: string[];
      "allowed_to_container_refs"?: string[];
      "active_strand_count_override_allowed"?: boolean;
      "allowed_tracks"?: string[];
      "denied_tracks"?: string[];
      "blob_presign_scope"?: {
        "allowed_purposes": Array<"media_inline" | "thumbnail" | "download">;
        "blob_ref_pattern"?: string;
        "realm_ids"?: string[];
      };
      "allowed_data_labels"?: string[];
      "allowed_endpoints"?: string[];
      "max_authority_depth"?: number;
      "authority_regrant_allowed"?: boolean;
      "applet_id"?: string;
      "executed_by"?: {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "registration_epoch"?: string;
      "ghost_external_namespace"?: {
        "protocol": string;
        "external_instance_id": string;
      };
      "blob_max_bytes"?: number;
      "blob_presign_max_ttl_ms"?: number;
      "max_total_blob_bytes"?: number;
      "max_artifact_bytes"?: number;
      "max_operation_count"?: number;
      "period_ms"?: number;
      "burst_operation_count"?: number;
      "constraint_scope"?: "per_actor" | "per_space" | "per_realm" | "global";
      "max_resource_count"?: number;
      "resource_kind"?: string;
      "approval_required"?: boolean;
      "approval_principal_ids"?: string[];
      "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
      "timeout_ms"?: number;
      "approval_threshold"?: "majority" | "unanimous" | number;
      "required_claims"?: unknown[];
      "trusted_claim_issuer_ids"?: string[];
      "claim_refresh_required"?: boolean;
      "claim_max_age_ms"?: number;
      "allowed_history_access_values"?: Array<"since_join" | "all_history_for_current_members">;
      "redacted_history_allowed"?: boolean;
      "encryption_required"?: boolean;
      "min_encryption_level"?: "none" | "mls_rfc9420" | "external";
      "plaintext_fallback_allowed"?: boolean;
      "audit_trail_required"?: boolean;
      "key_rotation_period_ms"?: number;
      "max_key_age_ms"?: number;
      "key_backup_required"?: boolean;
      "approved_key_issuer_ids"?: string[];
      "allowed_managed_actor_roles"?: "bot"[];
      "grantee_join_commit_id"?: string;
      "allowed_channel_bindings"?: Array<{
        "protocol": string;
        "external_instance_id": string;
        "external_location_id": string;
        "strand_id": string;
      }>;
      "ghost_lookup_namespaces"?: Array<{
        "protocol": string;
        "external_instance_id": string;
      }>;
    }>;
    "issued_at": string;
    "issuer_authority_refs": Array<{
      "kind": "grant";
      "grant_id": string;
    } | {
      "kind": "realm_root";
      "realm_id": string;
      "authority_event_id": string;
      "authority_generation": string;
    } | {
      "kind": "owned_agent";
      "realm_id": string;
      "controller_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "controller_join_event_id": string;
      "agent_join_event_id": string;
    }>;
  };
};

/** `invite-delivery-request.schema.json` — closed object schema. */
export type InviteDeliveryRequestBody = {
  "schema": "ak.schema.invite_delivery_request.v1";
  "invite_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  };
  "invite_commit": {
    "event_id": string;
    "commit_id": string;
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
    "previous_commit_id": string | null;
    "governance_generation": string;
    "authority_ref": string;
    "committed_at": string;
    "producer_signer_fact_digest"?: string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "signature": string;
    };
  };
  "producer_signer_fact": {
    "event_id": string;
    "actor": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    };
    "device_id": string;
    "verification_method": string;
    "key": {
      "public_key_base64url": string;
      "authorization_ref": {
        "event_id": string;
        "commit_id": string;
        "stream_ref": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "realm_control";
          "realm_id": string;
        };
        "stream_position": number;
      };
      "revision_anchor": {
        "commit_id": string;
        "stream_position": number;
      };
      "governance_generation": string;
    };
    "accepted_at": string;
    "endpoint_bundle_ref": string;
  };
  "authority_locator_hints": Array<{
    "service_kind": "station";
    "service_id": string;
    "endpoint_url"?: string;
    "source": "invite" | "directory" | "cache";
  }>;
  "invite_address": {
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  };
  "introduction_evidence": {
    "kind": "locator_ref";
    "principal_locator_digest": string;
  } | {
    "kind": "consent_grant";
    "consent_grant_event_id": string;
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "inviter_member_event_id": string;
    "invitee_member_event_id": string;
  } | {
    "kind": "handle_claim";
    "handle": string;
    "handle_claim": {
      "schema": "ak.schema.handle_claim.v1";
      "claim": {
        "schema": "ak.schema.handle_claim_core.v1";
        "handle": string;
        "handle_aliases": string[];
        "subject_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "issuer_id": string;
        "claim": {
          "kind": "handle_binding";
        } | {
          "kind": "organization_handle";
          "organization_id": string;
        };
        "visibility": "public" | "restricted" | "private";
        "audience": string | null;
        "issued_at": string;
        "expires_at": string | null;
        "source_event_ids": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoker": {
          "role": "issuer";
          "issuer_id": string;
        } | {
          "role": "holder";
          "subject_account_id": {
            "principal_id": string;
            "station_id": string;
          };
        };
        "revoked_at": string;
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "verification_method": string;
        "payload_digest"?: string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "signature": string;
      } & {
        "domain": "ak.handle_claim_status.v1";
        "proof_purpose": "status_attestation";
        [key: string]: unknown;
      };
    };
    "resolved_by"?: string;
    "resolved_at"?: string;
  } | {
    "kind": "explicit_address";
  };
  "endpoint_auth_bundles": Array<{
    "endpoint_bundle_ref": string;
    "bundle": {
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "did_webvh_control_proof": {
        "evidence_kind": "webvh_log";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
        "log_entries": Array<Record<string, unknown>>;
        "witness_records": Array<Record<string, unknown>>;
      };
      "generation_entries": Array<{
        "certificate": {
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_generation": number;
          "anchor_device_id": string;
          "anchor_signing_key": string;
          "anchor_hpke_key": string;
          "anchor_algorithms": string[];
          "initial_recovery_policy": {
            "policy_revision": number;
            "policy_digest": string;
            "custody_mode": "self_custodial" | "enterprise_custodial";
            "methods": Array<{
              "kind": "did_root";
            } | {
              "kind": "recovery_unlock";
              "keys": Array<{
                "verification_method": string;
                "public_key_multibase": string;
                "signature_algorithm": "Ed25519";
                "backup_hpke": {
                  "key_agreement_ref": string;
                  "key_agreement_algorithm": "X25519";
                  "public_key_multibase": string;
                  "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                  "use": "backup_hpke";
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                };
                "not_before": string;
                "expires_at": string;
                "revoked_at"?: string;
              }>;
            } | {
              "kind": "device_quorum";
              "min_device_count": number;
              "member_ids": string[];
            } | {
              "kind": "trusted_recovery_service";
              "services": Array<{
                "service_id": string;
                "audience": string;
                "authorization_verification_method": string;
              }>;
            }>;
            "cooldown_ms": number;
            "not_before": string;
            "expires_at": string | null;
          };
          "previous_generation_cert_digest": string | null;
          "previous_policy_digest": string | null;
          "issued_at": string;
          "anchor_device_pop_signature": string;
          "authority_proof": {
            "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
            "signer_kids": string[];
            "device_witnesses": Array<Array<{
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
              "device_generation": number;
              "delegation_depth": 1 | 2;
              "issuer_device_id": string;
              "endpoint_subject": {
                "kind": "human_device";
                "device_id": string;
                "signing_key": string;
                "hpke_key": string;
                "algorithms": string[];
              } | {
                "kind": "owned_agent_runtime";
                "agent_id": string;
                "key_id": string;
                "verification_method": string;
                "signing_key": string;
                "agent_key_scope_digest": string;
              } | {
                "kind": "ephemeral_session";
                "session_endpoint_digest": string;
                "signing_key": string;
                "allowed_scopes": string[];
              };
              "candidate_issued_at": string;
              "not_before": string;
              "expires_at": string;
              "candidate_pop_signature": string;
              "issuer_signature": string;
            }>>;
            "recovery_service_audience"?: string;
            "signatures": string[];
          };
        };
        "policy_updates": Array<{
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_generation": number;
          "previous_policy_digest": string;
          "policy": {
            "policy_revision": number;
            "policy_digest": string;
            "custody_mode": "self_custodial" | "enterprise_custodial";
            "methods": Array<{
              "kind": "did_root";
            } | {
              "kind": "recovery_unlock";
              "keys": Array<{
                "verification_method": string;
                "public_key_multibase": string;
                "signature_algorithm": "Ed25519";
                "backup_hpke": {
                  "key_agreement_ref": string;
                  "key_agreement_algorithm": "X25519";
                  "public_key_multibase": string;
                  "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
                  "use": "backup_hpke";
                  "not_before": string;
                  "expires_at": string;
                  "revoked_at"?: string;
                };
                "not_before": string;
                "expires_at": string;
                "revoked_at"?: string;
              }>;
            } | {
              "kind": "device_quorum";
              "min_device_count": number;
              "member_ids": string[];
            } | {
              "kind": "trusted_recovery_service";
              "services": Array<{
                "service_id": string;
                "audience": string;
                "authorization_verification_method": string;
              }>;
            }>;
            "cooldown_ms": number;
            "not_before": string;
            "expires_at": string | null;
          };
          "authority_proof": {
            "method": "did_root" | "recovery_unlock" | "device_quorum" | "trusted_recovery_service";
            "signer_kids": string[];
            "device_witnesses": Array<Array<{
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
              "device_generation": number;
              "delegation_depth": 1 | 2;
              "issuer_device_id": string;
              "endpoint_subject": {
                "kind": "human_device";
                "device_id": string;
                "signing_key": string;
                "hpke_key": string;
                "algorithms": string[];
              } | {
                "kind": "owned_agent_runtime";
                "agent_id": string;
                "key_id": string;
                "verification_method": string;
                "signing_key": string;
                "agent_key_scope_digest": string;
              } | {
                "kind": "ephemeral_session";
                "session_endpoint_digest": string;
                "signing_key": string;
                "allowed_scopes": string[];
              };
              "candidate_issued_at": string;
              "not_before": string;
              "expires_at": string;
              "candidate_pop_signature": string;
              "issuer_signature": string;
            }>>;
            "recovery_service_audience"?: string;
            "signatures": string[];
          };
          "republication_device_approval"?: {
            "approver_device_id": string;
            "capability_path": Array<{
              "account_id": {
                "principal_id": string;
                "station_id": string;
              };
              "device_generation": number;
              "delegation_depth": 1 | 2;
              "issuer_device_id": string;
              "endpoint_subject": {
                "kind": "human_device";
                "device_id": string;
                "signing_key": string;
                "hpke_key": string;
                "algorithms": string[];
              } | {
                "kind": "owned_agent_runtime";
                "agent_id": string;
                "key_id": string;
                "verification_method": string;
                "signing_key": string;
                "agent_key_scope_digest": string;
              } | {
                "kind": "ephemeral_session";
                "session_endpoint_digest": string;
                "signing_key": string;
                "allowed_scopes": string[];
              };
              "candidate_issued_at": string;
              "not_before": string;
              "expires_at": string;
              "candidate_pop_signature": string;
              "issuer_signature": string;
            }>;
            "signature": string;
          };
        }>;
      }>;
      "capability_certificates": Array<{
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "device_generation": number;
        "delegation_depth": 1 | 2;
        "issuer_device_id": string;
        "endpoint_subject": {
          "kind": "human_device";
          "device_id": string;
          "signing_key": string;
          "hpke_key": string;
          "algorithms": string[];
        } | {
          "kind": "owned_agent_runtime";
          "agent_id": string;
          "key_id": string;
          "verification_method": string;
          "signing_key": string;
          "agent_key_scope_digest": string;
        } | {
          "kind": "ephemeral_session";
          "session_endpoint_digest": string;
          "signing_key": string;
          "allowed_scopes": string[];
        };
        "candidate_issued_at": string;
        "not_before": string;
        "expires_at": string;
        "candidate_pop_signature": string;
        "issuer_signature": string;
      }>;
      "service_resolutions"?: Array<{
        "service_id": string;
        "service_kind": string;
        "method_history_evidence": {
          "evidence_kind": "webvh_log";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
          "log_entries": Array<Record<string, unknown>>;
          "witness_records": Array<Record<string, unknown>>;
        } | {
          "evidence_kind": "did_web_document";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        } | {
          "evidence_kind": "did_key_expansion";
          "boundary": {
            "from_method_history_head": string;
            "from_version_id": string;
            "to_method_history_head": string;
            "to_version_id": string;
          };
          "evidence": {
            "kind": "ak.did.binding_evidence.v1";
            "method": string;
            "document_digest": string;
            "method_proofs": Array<{
              "kind": "webvh_log";
              "history_head": string;
              "witnesses": Array<{
                "witness_did": string;
                "controlling_organization_did": string;
              }>;
              "witness_proofs_digest": string;
            }>;
          };
        };
        "normalized_did_document": {
          "did": string;
          "contexts": Array<string | Record<string, unknown>>;
          "controller_dids": string[];
          "also_known_as": string[];
          "verification_methods": Array<{
            "verification_method": string;
            "controller_did": string;
            "verification_method_suite": string;
            "public_key_material": Record<string, unknown>;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "authentication": Array<{
            "verification_method": string;
          }>;
          "assertion_methods": Array<{
            "verification_method": string;
          }>;
          "key_agreements": Array<{
            "verification_method": string;
          }>;
          "capability_invocations": Array<{
            "verification_method": string;
          }>;
          "capability_delegations": Array<{
            "verification_method": string;
          }>;
          "services": Array<{
            "uri": string;
            "protocol_names": string[];
            "endpoint": unknown;
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          }>;
          "metadata": {
            "primary_handle"?: string;
          };
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        };
      }>;
    };
  }>;
};

/** `invite-delivery-request.schema.json#/$defs/invite_delivery_response_body` — closed object schema. */
export type InviteDeliveryResponseBody = {
  "status": "accepted" | "duplicate" | "deferred";
  "disclosed_outcome"?: "delivered" | "blocked";
  "received_at"?: string;
  "retry_after_ms"?: number;
};

/** `invite-delivery-request.schema.json#/$defs/self_invite_dispatch_request_body` — closed object schema. */
export type SelfInviteDispatchRequestBody = {
  "schema": "ak.schema.invite_delivery_request.v1";
  "invite_address": {
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  };
  "introduction_evidence": {
    "kind": "locator_ref";
    "principal_locator": {
      "schema": "ak.schema.principal_locator.v1";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "service_resolution": {
        "inline": {
          "service_id": string;
          "service_kind": string;
          "method_history_evidence": {
            "evidence_kind": "webvh_log";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
            "log_entries": Array<Record<string, unknown>>;
            "witness_records": Array<Record<string, unknown>>;
          } | {
            "evidence_kind": "did_web_document";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          } | {
            "evidence_kind": "did_key_expansion";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          };
          "normalized_did_document": {
            "did": string;
            "contexts": Array<string | Record<string, unknown>>;
            "controller_dids": string[];
            "also_known_as": string[];
            "verification_methods": Array<{
              "verification_method": string;
              "controller_did": string;
              "verification_method_suite": string;
              "public_key_material": Record<string, unknown>;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "authentication": Array<{
              "verification_method": string;
            }>;
            "assertion_methods": Array<{
              "verification_method": string;
            }>;
            "key_agreements": Array<{
              "verification_method": string;
            }>;
            "capability_invocations": Array<{
              "verification_method": string;
            }>;
            "capability_delegations": Array<{
              "verification_method": string;
            }>;
            "services": Array<{
              "uri": string;
              "protocol_names": string[];
              "endpoint": unknown;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "metadata": {
              "primary_handle"?: string;
            };
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          };
        };
      } | {
        "resolution_url": string;
      };
      "route_assistance"?: {
        "mirror_hints": Array<{
          "mirror_id": string;
          "service_resolution": {
            "inline": {
              "service_id": string;
              "service_kind": string;
              "method_history_evidence": {
                "evidence_kind": "webvh_log";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
                "log_entries": Array<Record<string, unknown>>;
                "witness_records": Array<Record<string, unknown>>;
              } | {
                "evidence_kind": "did_web_document";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              } | {
                "evidence_kind": "did_key_expansion";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              };
              "normalized_did_document": {
                "did": string;
                "contexts": Array<string | Record<string, unknown>>;
                "controller_dids": string[];
                "also_known_as": string[];
                "verification_methods": Array<{
                  "verification_method": string;
                  "controller_did": string;
                  "verification_method_suite": string;
                  "public_key_material": Record<string, unknown>;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "authentication": Array<{
                  "verification_method": string;
                }>;
                "assertion_methods": Array<{
                  "verification_method": string;
                }>;
                "key_agreements": Array<{
                  "verification_method": string;
                }>;
                "capability_invocations": Array<{
                  "verification_method": string;
                }>;
                "capability_delegations": Array<{
                  "verification_method": string;
                }>;
                "services": Array<{
                  "uri": string;
                  "protocol_names": string[];
                  "endpoint": unknown;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "metadata": {
                  "primary_handle"?: string;
                };
                "extensions": Array<{
                  "name": string;
                  "value": unknown;
                }>;
              };
            };
          } | {
            "resolution_url": string;
          };
        }>;
      };
      "issued_at": string;
      "expires_at": string;
      "locator_ref_digest": string;
      "display_hint"?: {
        "display_name_hint"?: string;
        "avatar_blob_ref"?: string;
      };
      "proofs": Array<{
        "proof_purpose": "recipient_service_acceptance";
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        };
      }>;
    };
  } | {
    "kind": "consent_grant";
    "consent_grant_event_id": string;
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "inviter_member_event_id": string;
    "invitee_member_event_id": string;
  } | {
    "kind": "handle_claim";
    "handle": string;
    "handle_claim": {
      "schema": "ak.schema.handle_claim.v1";
      "claim": {
        "schema": "ak.schema.handle_claim_core.v1";
        "handle": string;
        "handle_aliases": string[];
        "subject_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "issuer_id": string;
        "claim": {
          "kind": "handle_binding";
        } | {
          "kind": "organization_handle";
          "organization_id": string;
        };
        "visibility": "public" | "restricted" | "private";
        "audience": string | null;
        "issued_at": string;
        "expires_at": string | null;
        "source_event_ids": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoker": {
          "role": "issuer";
          "issuer_id": string;
        } | {
          "role": "holder";
          "subject_account_id": {
            "principal_id": string;
            "station_id": string;
          };
        };
        "revoked_at": string;
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "verification_method": string;
        "payload_digest"?: string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "signature": string;
      } & {
        "domain": "ak.handle_claim_status.v1";
        "proof_purpose": "status_attestation";
        [key: string]: unknown;
      };
    };
    "resolved_by"?: string;
    "resolved_at"?: string;
  } | {
    "kind": "explicit_address";
  };
  "signed_invite_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  };
  "invite_id"?: never;
  "service_resolution"?: {
    "inline": {
      "service_id": string;
      "service_kind": string;
      "method_history_evidence": {
        "evidence_kind": "webvh_log";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
        "log_entries": Array<Record<string, unknown>>;
        "witness_records": Array<Record<string, unknown>>;
      } | {
        "evidence_kind": "did_web_document";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
      } | {
        "evidence_kind": "did_key_expansion";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
      };
      "normalized_did_document": {
        "did": string;
        "contexts": Array<string | Record<string, unknown>>;
        "controller_dids": string[];
        "also_known_as": string[];
        "verification_methods": Array<{
          "verification_method": string;
          "controller_did": string;
          "verification_method_suite": string;
          "public_key_material": Record<string, unknown>;
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        }>;
        "authentication": Array<{
          "verification_method": string;
        }>;
        "assertion_methods": Array<{
          "verification_method": string;
        }>;
        "key_agreements": Array<{
          "verification_method": string;
        }>;
        "capability_invocations": Array<{
          "verification_method": string;
        }>;
        "capability_delegations": Array<{
          "verification_method": string;
        }>;
        "services": Array<{
          "uri": string;
          "protocol_names": string[];
          "endpoint": unknown;
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        }>;
        "metadata": {
          "primary_handle"?: string;
        };
        "extensions": Array<{
          "name": string;
          "value": unknown;
        }>;
      };
    };
  } | {
    "resolution_url": string;
  };
} | {
  "schema": "ak.schema.invite_delivery_request.v1";
  "invite_address": {
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
  };
  "introduction_evidence": {
    "kind": "locator_ref";
    "principal_locator": {
      "schema": "ak.schema.principal_locator.v1";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "service_resolution": {
        "inline": {
          "service_id": string;
          "service_kind": string;
          "method_history_evidence": {
            "evidence_kind": "webvh_log";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
            "log_entries": Array<Record<string, unknown>>;
            "witness_records": Array<Record<string, unknown>>;
          } | {
            "evidence_kind": "did_web_document";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          } | {
            "evidence_kind": "did_key_expansion";
            "boundary": {
              "from_method_history_head": string;
              "from_version_id": string;
              "to_method_history_head": string;
              "to_version_id": string;
            };
            "evidence": {
              "kind": "ak.did.binding_evidence.v1";
              "method": string;
              "document_digest": string;
              "method_proofs": Array<{
                "kind": "webvh_log";
                "history_head": string;
                "witnesses": Array<{
                  "witness_did": string;
                  "controlling_organization_did": string;
                }>;
                "witness_proofs_digest": string;
              }>;
            };
          };
          "normalized_did_document": {
            "did": string;
            "contexts": Array<string | Record<string, unknown>>;
            "controller_dids": string[];
            "also_known_as": string[];
            "verification_methods": Array<{
              "verification_method": string;
              "controller_did": string;
              "verification_method_suite": string;
              "public_key_material": Record<string, unknown>;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "authentication": Array<{
              "verification_method": string;
            }>;
            "assertion_methods": Array<{
              "verification_method": string;
            }>;
            "key_agreements": Array<{
              "verification_method": string;
            }>;
            "capability_invocations": Array<{
              "verification_method": string;
            }>;
            "capability_delegations": Array<{
              "verification_method": string;
            }>;
            "services": Array<{
              "uri": string;
              "protocol_names": string[];
              "endpoint": unknown;
              "extensions": Array<{
                "name": string;
                "value": unknown;
              }>;
            }>;
            "metadata": {
              "primary_handle"?: string;
            };
            "extensions": Array<{
              "name": string;
              "value": unknown;
            }>;
          };
        };
      } | {
        "resolution_url": string;
      };
      "route_assistance"?: {
        "mirror_hints": Array<{
          "mirror_id": string;
          "service_resolution": {
            "inline": {
              "service_id": string;
              "service_kind": string;
              "method_history_evidence": {
                "evidence_kind": "webvh_log";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
                "log_entries": Array<Record<string, unknown>>;
                "witness_records": Array<Record<string, unknown>>;
              } | {
                "evidence_kind": "did_web_document";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              } | {
                "evidence_kind": "did_key_expansion";
                "boundary": {
                  "from_method_history_head": string;
                  "from_version_id": string;
                  "to_method_history_head": string;
                  "to_version_id": string;
                };
                "evidence": {
                  "kind": "ak.did.binding_evidence.v1";
                  "method": string;
                  "document_digest": string;
                  "method_proofs": Array<{
                    "kind": "webvh_log";
                    "history_head": string;
                    "witnesses": Array<{
                      "witness_did": string;
                      "controlling_organization_did": string;
                    }>;
                    "witness_proofs_digest": string;
                  }>;
                };
              };
              "normalized_did_document": {
                "did": string;
                "contexts": Array<string | Record<string, unknown>>;
                "controller_dids": string[];
                "also_known_as": string[];
                "verification_methods": Array<{
                  "verification_method": string;
                  "controller_did": string;
                  "verification_method_suite": string;
                  "public_key_material": Record<string, unknown>;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "authentication": Array<{
                  "verification_method": string;
                }>;
                "assertion_methods": Array<{
                  "verification_method": string;
                }>;
                "key_agreements": Array<{
                  "verification_method": string;
                }>;
                "capability_invocations": Array<{
                  "verification_method": string;
                }>;
                "capability_delegations": Array<{
                  "verification_method": string;
                }>;
                "services": Array<{
                  "uri": string;
                  "protocol_names": string[];
                  "endpoint": unknown;
                  "extensions": Array<{
                    "name": string;
                    "value": unknown;
                  }>;
                }>;
                "metadata": {
                  "primary_handle"?: string;
                };
                "extensions": Array<{
                  "name": string;
                  "value": unknown;
                }>;
              };
            };
          } | {
            "resolution_url": string;
          };
        }>;
      };
      "issued_at": string;
      "expires_at": string;
      "locator_ref_digest": string;
      "display_hint"?: {
        "display_name_hint"?: string;
        "avatar_blob_ref"?: string;
      };
      "proofs": Array<{
        "proof_purpose": "recipient_service_acceptance";
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        };
      }>;
    };
  } | {
    "kind": "consent_grant";
    "consent_grant_event_id": string;
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "inviter_member_event_id": string;
    "invitee_member_event_id": string;
  } | {
    "kind": "handle_claim";
    "handle": string;
    "handle_claim": {
      "schema": "ak.schema.handle_claim.v1";
      "claim": {
        "schema": "ak.schema.handle_claim_core.v1";
        "handle": string;
        "handle_aliases": string[];
        "subject_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "issuer_id": string;
        "claim": {
          "kind": "handle_binding";
        } | {
          "kind": "organization_handle";
          "organization_id": string;
        };
        "visibility": "public" | "restricted" | "private";
        "audience": string | null;
        "issued_at": string;
        "expires_at": string | null;
        "source_event_ids": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoker": {
          "role": "issuer";
          "issuer_id": string;
        } | {
          "role": "holder";
          "subject_account_id": {
            "principal_id": string;
            "station_id": string;
          };
        };
        "revoked_at": string;
        "proof": {
          "verification_method": string;
          "payload_digest"?: string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "signature": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "verification_method": string;
        "payload_digest"?: string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "signature": string;
      } & {
        "domain": "ak.handle_claim_status.v1";
        "proof_purpose": "status_attestation";
        [key: string]: unknown;
      };
    };
    "resolved_by"?: string;
    "resolved_at"?: string;
  } | {
    "kind": "explicit_address";
  };
  "signed_invite_event"?: never;
  "invite_id": string;
  "service_resolution"?: {
    "inline": {
      "service_id": string;
      "service_kind": string;
      "method_history_evidence": {
        "evidence_kind": "webvh_log";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
        "log_entries": Array<Record<string, unknown>>;
        "witness_records": Array<Record<string, unknown>>;
      } | {
        "evidence_kind": "did_web_document";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
      } | {
        "evidence_kind": "did_key_expansion";
        "boundary": {
          "from_method_history_head": string;
          "from_version_id": string;
          "to_method_history_head": string;
          "to_version_id": string;
        };
        "evidence": {
          "kind": "ak.did.binding_evidence.v1";
          "method": string;
          "document_digest": string;
          "method_proofs": Array<{
            "kind": "webvh_log";
            "history_head": string;
            "witnesses": Array<{
              "witness_did": string;
              "controlling_organization_did": string;
            }>;
            "witness_proofs_digest": string;
          }>;
        };
      };
      "normalized_did_document": {
        "did": string;
        "contexts": Array<string | Record<string, unknown>>;
        "controller_dids": string[];
        "also_known_as": string[];
        "verification_methods": Array<{
          "verification_method": string;
          "controller_did": string;
          "verification_method_suite": string;
          "public_key_material": Record<string, unknown>;
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        }>;
        "authentication": Array<{
          "verification_method": string;
        }>;
        "assertion_methods": Array<{
          "verification_method": string;
        }>;
        "key_agreements": Array<{
          "verification_method": string;
        }>;
        "capability_invocations": Array<{
          "verification_method": string;
        }>;
        "capability_delegations": Array<{
          "verification_method": string;
        }>;
        "services": Array<{
          "uri": string;
          "protocol_names": string[];
          "endpoint": unknown;
          "extensions": Array<{
            "name": string;
            "value": unknown;
          }>;
        }>;
        "metadata": {
          "primary_handle"?: string;
        };
        "extensions": Array<{
          "name": string;
          "value": unknown;
        }>;
      };
    };
  } | {
    "resolution_url": string;
  };
};

/** `stream-commit.schema.json#/$defs/stream_head` — closed object schema. */
export type CommitStreamHead = {
  "stream_ref": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "realm_control";
    "realm_id": string;
  };
  "stream_position": number;
  "commit_id": string;
};

/** `service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission` — closed object schema. */
export type EventAdmissionSubmission = {
  "event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.actor_profile.create" | "ak.actor_profile.realm_override" | "ak.actor_profile.update" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.deactivate" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.pause" | "ak.agent.provision" | "ak.agent.resume" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.create" | "ak.realm.actor.status.set" | "ak.realm.actor.update" | "ak.realm.alias" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.lifecycle.set" | "ak.realm.link" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.profile" | "ak.realm.settings.update" | "ak.realm.tombstone" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.sidecar.context.attach" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      };
      "call_id": string;
    };
    "actor_id": {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "executed_by"?: {
      "kind": "account";
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
    } | {
      "kind": "service";
      "service_id": string;
    } | {
      "kind": "realm";
      "realm_actor_id": {
        "realm_id": string;
        "bot_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "authorization_ref"?: string | "ak.authority.direct_conversation_participant.v1" | "ak.authority.direct_conversation_bootstrap_participant.v1" | "ak.authority.owned_agent_birth_anchor.v1";
    "applet_id"?: string;
    "external_ref"?: {
      "schema"?: string;
      "protocol"?: string;
      "external_instance_id"?: string;
      "external_location_id"?: string;
      "external_event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
    };
    "created_at": string;
    "semantic_refs"?: Array<{
      "id": string;
      "role": "authorized_by";
      "critical": boolean;
    } | {
      "id": string;
      "role": "attestation" | "parent_event" | "after" | "audit_pair" | "recovery_capability" | "accountability" | "bootstrap_genesis" | "disclosure_authorization" | "capture_stop" | "direct_conversation_binding" | "direct_conversation_founding_unit" | "direct_conversation_contact_round" | "direct_conversation_agent_provision";
      "critical": boolean;
    }>;
    "payload": Record<string, unknown>;
    "producer_proof": {
      "verification_method": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "signature": string;
    };
  };
  "approval_signatures"?: Array<{
    "input": {
      "approval_context": {
        "context_kind": "grant";
        "grant_id": string;
      } | {
        "context_kind": "realm_governance";
      } | {
        "context_kind": "list_wip";
        "list_space_id": string;
        "list_policy_revision": {
          "commit_id": string;
          "stream_position": number;
        };
      } | {
        "context_kind": "management";
        "management_operation": "join" | "publish" | "create_bot" | "map_ghost";
        "effective_scope": {
          "kind": "realm";
          "realm_id": string;
        };
        "expected_commit_id": string;
        "issued_at": string;
        "expires_at": string;
      };
      "approval_target": {
        "target_kind": "event";
        "event_id": string;
      } | {
        "target_kind": "operation";
      };
      "request_canonical_digest": string;
      "operation": string;
      "action": string;
      "realm_id": string;
      "initiating_actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "approver_did": string;
      "approved_at": string;
      "nonce": string;
    };
    "proof": {
      "verification_method": string;
      "signature": string;
    };
  }>;
  "mls_join_keypackage_grant"?: {
    "admission_token": string;
    "join_event_id": string;
    "join_event_envelope_digest": string;
    "realm_id": string;
    "effective_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "target": {
      "actor_id": {
        "kind": "account";
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
      } | {
        "kind": "service";
        "service_id": string;
      } | {
        "kind": "realm";
        "realm_actor_id": {
          "realm_id": string;
          "bot_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
      "endpoint": {
        "kind": "device";
        "device_id": string;
      } | {
        "kind": "agent_runtime";
        "verification_method": string;
      };
      "authorization_event_id": string;
      "verification_method": string;
    };
    "issued_at": string;
    "expires_at": string;
    "signature": {
      "verification_method": string;
      "signature": string;
    };
  };
  "mls_group_state_material"?: {
    "group_info_base64url": string;
    "ratchet_tree_base64url": string;
  };
  "recovery_policy_approval"?: {
    "core": {
      "approval_nonce": string;
      "account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "session_grant_ref": {
        "issuer_id": string;
        "id": string;
      };
      "device_id": string;
      "holder_jkt": string;
      "target": {
        "realm_id": string;
        "event_id": string;
        "event_digest": string;
      };
      "issued_at": string;
      "expires_at": string;
      "verification_method": string;
    };
    "signature": string;
  };
  "agent_runtime_key_claim"?: {
    "agent_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "principal_control_realm_id": string;
    "runtime_installation_id"?: string;
    "public_key": {
      "kty": "OKP";
      "algorithm": "Ed25519";
      "key": string;
    };
    "proof_of_possession": {
      "signature_algorithm": "Ed25519";
      "expires_at": string;
      "created_at": string;
      "signature": string;
    };
  };
  "request_attestation"?: {
    "home_station_id": string;
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "agent_id": string;
    "target_realm_id": string;
    "request_event_id": string;
    "descriptor_digest": string;
    "request_expires_at": string;
    "verification_method": string;
    "signature": string;
  };
  "device_revoke_approval"?: {
    "issuer_id": string;
    "station_id": string;
    "account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "authorizing_device_id": string;
    "device_generation": number;
    "revoke_event_id": string;
    "issued_at": string;
    "expires_at": string;
    "verification_method": string;
    "signature": string;
  };
  "request_descriptor"?: {
    "request_id": string;
    "request_canonical_digest": string;
    "proposed_action": string;
    "target_descriptor": unknown;
  };
  "authority_locator_hints"?: Array<{
    "service_kind": "station";
    "service_id": string;
    "endpoint_url"?: string;
    "source": "invite" | "directory" | "cache";
  }>;
};

/** `current-state.schema.json#/$defs/mls_group_value` — closed object schema. */
export type MlsGroupValue = {
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "realm_genesis";
  } | {
    "kind": "realm_control";
    "realm_id": string;
  } | {
    "kind": "call";
    "parent_scope": {
      "kind": "realm";
      "realm_id": string;
    };
    "call_id": string;
  };
  "genesis_event_id": string;
  "cipher_suite": string;
  "current_mls_commit_event_id": string;
  "epoch": string;
  "current_key_access_revision": string;
  "covered_key_access_revision": string;
  "public_tree_ref": string;
};

const grantable = new Set<string>(["ak.agent.action_approve","ak.agent.action_reject","ak.agent.action_request","ak.agent.deactivate","ak.agent.join","ak.agent.key.authorize","ak.agent.key.revoke","ak.agent.pause","ak.agent.provision_identity","ak.agent.publish","ak.agent.replace_participation","ak.agent.resume","ak.applet.bot.provision","ak.applet.bridge_error","ak.applet.configure","ak.applet.join","ak.applet.publish","ak.audit.accessed","ak.call.join","ak.call.moderate","ak.call.record","ak.call.screen_share","ak.call.signal.send","ak.call.transcribe","ak.capability.grant","ak.capability.revoke","ak.contact.scope.update","ak.event.read","ak.invite.cancel","ak.invite.create","ak.invite.revoke","ak.member.leave.own","ak.member.rejoin.own","ak.message.create","ak.message.mention.broadcast","ak.message.redact","ak.message.redact.own","ak.message.revise","ak.message.revise.own","ak.message.stream.send","ak.mls.commit","ak.mls.genesis","ak.mls.history_grant","ak.moderation.decision","ak.moderation.decision.lift","ak.moderation.review.resolve","ak.object.archive","ak.object.read","ak.object.read_content","ak.object.read_history","ak.object.read_metadata","ak.object.restore","ak.object.stage.set","ak.pin.add","ak.pin.remove","ak.pin.reorder","ak.policy.action","ak.policy.manage","ak.policy.set","ak.poll.close","ak.reaction.add","ak.reaction.remove","ak.reaction.remove.others","ak.read_cursor.advance","ak.realm.actor.audit","ak.realm.actor.manage","ak.realm.actor.update","ak.realm.admin","ak.realm.alias","ak.realm.archive","ak.realm.create","ak.realm.default_strand.set","ak.realm.discover","ak.realm.freeze","ak.realm.ghost.audit","ak.realm.ghost.create","ak.realm.ghost.profile.update","ak.realm.ghost.resolve","ak.realm.ghost.status.set","ak.realm.link","ak.realm.media_service","ak.realm.member_origin.read","ak.realm.notification.audit","ak.realm.owner","ak.realm.plaintext_visible_services","ak.realm.preview_policy","ak.realm.profile","ak.realm.search_policy","ak.realm_invite_link.create","ak.realm_invite_link.revoke","ak.receipt.broadcast","ak.relation.create","ak.relation.replace","ak.relation.tombstone","ak.relation.update","ak.rsvp.set","ak.schema.define","ak.sidecar.ensure","ak.sidecar.exchange.control","ak.sidecar.write","ak.space.archive","ak.space.create","ak.space.parent","ak.space.rebalance_ranks","ak.space.restore","ak.space.tombstone","ak.space.update","ak.strand.archive","ak.strand.create","ak.strand.move","ak.strand.read","ak.strand.reorder","ak.strand.restore","ak.strand.stage.set","ak.strand.tracks.update","ak.strand.update","ak.strand.watch.set","ak.typing.broadcast"]);
export function requireGrantAction(action: string): CapabilityGrantObject["actions"][number] {
  if (!grantable.has(action)) throw new Error("Action cannot be granted: " + action);
  return action as CapabilityGrantObject["actions"][number];
}
