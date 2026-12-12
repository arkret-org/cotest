// GENERATED FILE — DO NOT EDIT BY HAND.
//
// Source: arkret/spec/v1/artifacts/schemas/*.json
// Producer: e2e/scripts/generate-wire-types.mjs
//
// Regenerate with `npm run gen:wire-types`; `npm run check:wire-types` fails
// when this file no longer matches the spec artifacts. Annotate hand-built wire
// literals with these types so an unregistered member is a `tsc` error rather
// than a live-server rejection.

/** `keypackage-operations.schema.json#/$defs/keypackages_upload_response_body` — closed object schema. */
export type KeyPackagesUploadResponseBody = {
  "accepted_count": number;
  "rejections"?: Array<{
    "keypackage_ref"?: string;
    "device_id"?: string;
    "reason_code": string;
    "retry_after_ms"?: number;
  }>;
  "keypackage_refs"?: string[];
};

/** `applet-package.schema.json` — closed object schema. */
export type AppletPackage = {
  "schema": "ak.schema.applet_package.v1";
  "package_id": string;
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
  "receive_events": boolean;
  "receive_signals": boolean;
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
            "principal_id": string;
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
        "match_scope"?: "exact" | "realm_wide";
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
  "package_digest": string;
  "registration_epoch": string;
  "expires_at"?: string;
  "created_at": string;
  "proof": {
    "kind": "detached_jws";
    "verification_method": string;
    "payload_digest": string;
    "created_at": string;
    "domain"?: string;
    "audience"?: string | string[];
    "jws": string;
  };
};

/** `applet-install-operations.schema.json#/$defs/applet_install_request_body` — closed object schema. */
export type AppletInstallRequestBody = {
  "applet_package": {
    "schema": "ak.schema.applet_package.v1";
    "package_id": string;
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
    "receive_events": boolean;
    "receive_signals": boolean;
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
              "principal_id": string;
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
          "match_scope"?: "exact" | "realm_wide";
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
    "package_digest": string;
    "registration_epoch": string;
    "expires_at"?: string;
    "created_at": string;
    "proof": {
      "kind": "detached_jws";
      "verification_method": string;
      "payload_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "jws": string;
    };
  };
  "authoring_request_basis": {
    "schema": "ak.schema.applet_install_authoring_request_basis.v1";
    "purpose": "install_applet";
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
        "principal_id": string;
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
      "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "sidecar_genesis";
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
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
          "principal_id": string;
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
          "principal_id": string;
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
        "network_id"?: string;
        "instance_id"?: string;
        "user_id"?: string;
        "location_id"?: string;
        "event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
        [key: string]: unknown;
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
        "kind": "detached_jws";
        "verification_method": string;
        "event_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "jws": string;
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
              "unversioned_refetch": false;
              [key: string]: unknown;
            } | {
              "method": "did:webvh";
              "unversioned_refetch": false;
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
      "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "sidecar_genesis";
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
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
          "principal_id": string;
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
          "principal_id": string;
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
        "network_id"?: string;
        "instance_id"?: string;
        "user_id"?: string;
        "location_id"?: string;
        "event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
        [key: string]: unknown;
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
        "kind": "detached_jws";
        "verification_method": string;
        "event_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "jws": string;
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
  "install_id": string;
  "applet_id": string;
  "service_id": string;
  "registration_event_ref": string;
  "registration_epoch": string;
  "capability_grant_refs": string[];
  "e2ee_authorization_refs": string[];
  "widget_policy_ref": string | null;
  "effective_status": "installed" | "partially_installed";
  "rejections": Array<{
    "requested_scope"?: string;
    "reason_code": string;
  }>;
};

/** `applet-bot-operations.schema.json#/$defs/bot_preview_request_body` — closed object schema. */
export type AppletBotPreviewRequestBody = {
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "service_id": string;
  "request_id": string;
  "display_name"?: string;
};

/** `applet-authority-material.schema.json#/$defs/applet_authority_material_request_body` — closed object schema. */
export type AppletAuthorityMaterialRequestBody = {
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "grant_ids": string[];
};

/** `applet-authority-material.schema.json#/$defs/response_body` — closed object schema. */
export type AppletAuthorityMaterialResponseBody = {
  "applet_id": string;
  "service_id": string;
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  };
  "registration": {
    "commit": {
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
      "previous_commit_ref": string | null;
      "event_ref": string;
      "governance_generation": string;
      "authority_ref": string;
      "committed_at": string;
      "producer_signer_fact_digest"?: string;
      "signature": {
        "context": "ak.stream_commit_signature.v1";
        "signature_algorithm": "Ed25519";
        "verification_method": string;
        "signed_digest": string;
        "created_at": string;
        "signature": string;
      };
    };
    "event": {
      "event_id": string;
      "kind": "ak.agent.action_approve" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "sidecar_genesis";
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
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
          "principal_id": string;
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
          "principal_id": string;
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
        "network_id"?: string;
        "instance_id"?: string;
        "user_id"?: string;
        "location_id"?: string;
        "event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
        [key: string]: unknown;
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
        "kind": "detached_jws";
        "verification_method": string;
        "event_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "jws": string;
      };
    };
    "producer_device_evidence"?: {
      "device_projection_attestation": {
        "attestation": {
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_id": string;
          "device_signing_key_did": string;
          "hpke_key": string;
          "device_authorize_event_id": string;
          "authorized_generation_ref": number;
          "device_status": "active";
          "attested_at": string;
          "expires_at": string;
          "authorization_window": {
            "not_before": string;
            "expires_at": string | null;
          };
          "owner_transfer_acceptance_intent_digest"?: string;
        };
        "proof": {
          "verification_method": string;
          "created_at": string;
          "jws": string;
        };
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
      "authorized_generation_ref": number;
    };
  };
  "grant_events": Array<{
    "commit": {
      "commit_id": string;
      "stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "stream_position": number;
      "previous_commit_ref": string | null;
      "event_ref": string;
      "governance_generation": string;
      "authority_ref": string;
      "committed_at": string;
      "producer_signer_fact_digest"?: string;
      "signature": {
        "context": "ak.stream_commit_signature.v1";
        "signature_algorithm": "Ed25519";
        "verification_method": string;
        "signed_digest": string;
        "created_at": string;
        "signature": string;
      };
    };
    "event": {
      "event_id": string;
      "kind": "ak.agent.action_approve" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
      "scope_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "sidecar_genesis";
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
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
          "principal_id": string;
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
          "principal_id": string;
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
        "network_id"?: string;
        "instance_id"?: string;
        "user_id"?: string;
        "location_id"?: string;
        "event_id"?: string;
        "external_id"?: string;
        "uri"?: string;
        [key: string]: unknown;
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
        "kind": "detached_jws";
        "verification_method": string;
        "event_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
        "jws": string;
      };
    };
    "producer_device_evidence"?: {
      "device_projection_attestation": {
        "attestation": {
          "account_id": {
            "principal_id": string;
            "station_id": string;
          };
          "device_id": string;
          "device_signing_key_did": string;
          "hpke_key": string;
          "device_authorize_event_id": string;
          "authorized_generation_ref": number;
          "device_status": "active";
          "attested_at": string;
          "expires_at": string;
          "authorization_window": {
            "not_before": string;
            "expires_at": string | null;
          };
          "owner_transfer_acceptance_intent_digest"?: string;
        };
        "proof": {
          "verification_method": string;
          "created_at": string;
          "jws": string;
        };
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
      "authorized_generation_ref": number;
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
        "kind": "sidecar";
        "sidecar_id": string;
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
              "principal_id": string;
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
              "principal_id": string;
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
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "id"?: string;
        "schema": "ak.schema.relation.v1";
        "realm_id": string;
        "effective_scope"?: {
          "kind": "realm";
          "realm_id": string;
        };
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "to_ref": string | {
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "rank"?: string;
        "fields"?: Record<string, unknown>;
        "state"?: "active" | "tombstoned";
        "state_changed_at"?: string;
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
            "principal_id": string;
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
            "principal_id": string;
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
    } | {
      "selector": {
        "kind": "moderation_state";
        "target_ref": string;
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "assertions": Array<{
          "tag_id": string;
          "value": {
            "target_ref": string;
            "decision": "hard_deny" | "quarantine" | "require_review";
            "issuer_id": string;
            "request_canonical_digest": string;
            "action"?: "deny_join" | "deny_restricted_join" | "deny_invite" | "deny_write" | "deny_federation" | "quarantine_message" | "require_review" | "redact_on_accept" | "shadow_collapse";
            "reason_code"?: string;
            "reason"?: string;
            "effective_at"?: string;
            "expires_at"?: string | null;
          } | {
            "target_ref": string;
            "decision_ref": string;
            "expected_commit_id": string;
            "reason_code"?: string;
            "reason"?: string;
            "effective_at"?: string;
          } | {
            "target_ref": string;
            "issuer_id": string;
            "request_canonical_digest": string;
            "action"?: "deny_join" | "deny_restricted_join" | "deny_invite" | "deny_write" | "deny_federation" | "quarantine_message" | "require_review" | "redact_on_accept" | "shadow_collapse";
            "reason_code"?: string;
            "reason"?: string;
            "expires_at"?: string | null;
            "expected_commit_id": string;
            "decision_refs": string[];
            "resolution": "allow" | "quarantine" | "hard_deny";
          };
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
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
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
        "kind": "capability_grant";
        "grant_id": string;
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "id": string;
        "schema": "ak.schema.capability.v1";
        "realm_id"?: string;
        "issuer_id": {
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
            "principal_id": string;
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
            "principal_id": string;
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
          [key: string]: unknown;
        };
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
              "principal_id": string;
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
          "match_scope"?: "exact" | "realm_wide";
          "realm_ghost_id"?: {
            "realm_id": string;
            "ghost_id": string;
          };
        }>;
        "constraints"?: Array<{
          "constraint_id"?: string;
          "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
          "effect": "allow" | "deny" | "quarantine" | "require_review";
          "evaluation_class"?: "stateless" | "grant_local" | "realm_state" | "external";
          "constraint_subkind"?: "claim" | "approval" | "accountability" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
          "applies_to_actions"?: string[];
          "not_before"?: string;
          "expires_at"?: string;
          "recurrence"?: {
            "frequency"?: "daily" | "weekly" | "monthly" | "custom";
            "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
            "window_start"?: string;
            "window_end"?: string;
            "timezone"?: string;
            [key: string]: unknown;
          };
          "max_duration_ms"?: number;
          "max_session_duration_ms"?: number;
          "expires_after_ms"?: number;
          "message_edit_window_ms"?: number;
          "message_redact_window_ms"?: number;
          "redact_after_window_allowed"?: boolean;
          "condition"?: {
            "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
            [key: string]: unknown;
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
          "allowed_session_ids"?: string[];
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
          "authority_path_ids"?: string[];
          "authority_regrant_allowed"?: boolean;
          "authority_scope"?: "narrowing_only" | "same_scope" | "custom";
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
              "principal_id": string;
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
            "instance_id": unknown;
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
          "approval_mode"?: "before_commit";
          "approval_principal_ids"?: string[];
          "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
          "timeout_ms"?: number;
          "approval_threshold"?: "majority" | "unanimous" | number;
          "accountability_required"?: boolean;
          "guardian_approval_required"?: boolean;
          "controller_approval_required"?: boolean;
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
          "allowed_managed_actor_roles"?: Array<"bot" | "ghost">;
          "grantee_join_commit_id"?: string;
        }>;
        "issued_at": string;
        "status": "active" | "revoked" | "relinquished";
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
            "principal_id": string;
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "revoked_at"?: string;
        "issuer_authority_refs": Array<{
          "kind": "grant";
          "grant_id": string;
        } | {
          "kind": "realm_root";
          "realm_id": string;
          "authority_event_ref": string;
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
          "authority_event_ref": string;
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
      };
    } | {
      "selector": {
        "kind": "calendar_schedule_source";
        "strand_id": string;
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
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
          "kind": "sidecar";
          "sidecar_id": string;
        } | {
          "kind": "realm_genesis";
        } | {
          "kind": "realm_control";
          "realm_id": string;
        } | {
          "kind": "sidecar_genesis";
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "sidecar";
            "sidecar_id": string;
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
            "kind": "sidecar";
            "sidecar_id": string;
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
              "kind": "sidecar";
              "sidecar_id": string;
            } | {
              "kind": "realm_control";
              "realm_id": string;
            };
            "stream_position": number;
          };
          "event_kind": "ak.strand.create" | "ak.strand.update";
          "signer_id": {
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
              "principal_id": string;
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
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "id": string;
        "schema": "ak.schema.policy.v1";
        "realm_id"?: string;
        "policy_kind": "access" | "encryption" | "retention" | "federation" | "moderation" | "discoverability" | "join" | "history_access" | "plaintext_visibility" | "media" | "applet" | "agent";
        "rules": Array<{
          "rule_id": string;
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
            "match_subdomains"?: boolean;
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
                "principal_id": string;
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
              "kind"?: "account";
              [key: string]: unknown;
            };
          };
          "applet_operations"?: Array<"install" | "create_bot" | "map_ghost" | "join" | "authorize" | "execute" | "read" | "deliver" | "publish" | "serve" | "invoke">;
          "review_requirement"?: {
            "approver_actor_ids": Array<{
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
                "principal_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            }>;
            "min_approver_count": number;
            "max_age_ms": number;
          };
        }>;
        "default_effect": "allow" | "deny" | "quarantine" | "require_review";
        "default_review_requirement"?: {
          "approver_actor_ids": Array<{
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
              "principal_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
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
            "principal_id": string;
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
            "principal_id": string;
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
        "schema": "ak.schema.recovery_policy.v1";
        "policy_id": string;
        "account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "policy_revision": number;
        "supersedes_id": null | string;
        "trust_domain": string;
        "cooldown_ms"?: number;
        "issued_at": string;
        "not_before"?: string;
        "expires_at"?: null | string;
        "signature_proof": {
          "verification_method": string;
          "signature_algorithm": "Ed25519";
          "signature": string;
        };
        "methods": Array<{
          "kind": "did_root";
        } | {
          "kind": "recovery_unlock";
          "keys": Array<{
            "verification_method": string;
            "public_key_multibase": string;
            "signature_algorithm": "Ed25519";
            "not_before": string;
            "expires_at": string;
            "revoked_at"?: null | string;
            "backup_hpke": {
              "key_agreement_ref": string;
              "key_agreement_algorithm": "X25519";
              "public_key_multibase": string;
              "hpke_suites": Array<"ak.hpke_x25519_aead_chacha20poly1305.v1" | "ak.hpke_x25519_aead_aes256gcm.v1">;
              "use": "backup_hpke";
              "not_before": string;
              "expires_at": string;
              "revoked_at"?: null | string;
            };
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
      };
    } | {
      "selector": {
        "kind": "applet_registration";
        "applet_id": string;
        "service_id": string;
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "applet_id": string;
        "service_id": string;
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
        "receive_events": boolean;
        "receive_signals": boolean;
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
                    "principal_id": string;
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
                "match_scope"?: "exact" | "realm_wide";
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
          "registration_epoch_evidence": {
            "did": string;
            "document_digest": string;
            "method_version_evidence": {
              "method": "did:webvh" | "did:key";
              "unversioned_refetch": false;
              [key: string]: unknown;
            } | {
              "method": "did:webvh";
              "unversioned_refetch": false;
              [key: string]: unknown;
            };
            "accepted_signing_keys": Array<{
              "key_ref": string;
              "public_key_digest": string;
            }>;
          };
        };
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "jws": string;
        };
        "created_at": string;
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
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
        "kind": "sidecar";
        "sidecar_id": string;
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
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
        "encryption_mode": "mls_required" | "plaintext_allowed";
      };
    } | {
      "selector": {
        "kind": "sidecar_context";
        "sidecar_id": string;
        "source_context_ref": {
          "kind": "strand";
          "strand_id": string;
        } | {
          "kind": "relation";
          "relation_id": string;
        };
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "source_context_ref": {
          "kind": "strand";
          "strand_id": string;
        } | {
          "kind": "relation";
          "relation_id": string;
        };
        "version": number;
        "predecessor_event_ref"?: string;
      };
    } | {
      "selector": {
        "kind": "sidecar_exchange_controls";
        "sidecar_id": string;
        "source_context_ref": {
          "kind": "strand";
          "strand_id": string;
        } | {
          "kind": "relation";
          "relation_id": string;
        };
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "value": {
        "assertions": Array<{
          "tag_id": string;
          "value": unknown;
        }>;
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
          "principal_id": string;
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
          "principal_id": string;
        };
      } | {
        "kind": "ghost";
        "realm_ghost_id": {
          "realm_id": string;
          "ghost_id": string;
        };
      };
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
        "kind": "sidecar";
        "sidecar_id": string;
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
  "nonce": string;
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
    "link_proof": {
      "signature_algorithm": "Ed25519";
      "transcript_digest": string;
      "signature": string;
    };
  };
};

/** `message-authoring.schema.json#/$defs/message_authoring_intent` — closed object schema. */
export type MessageAuthoringIntent = {
  "strand_id": string;
  "track_name": "discussion";
  "content": {
    "kind": "plaintext";
    "content": {
      "kind": string;
      "body": string;
      "format"?: "plain" | "markdown" | "prosemirror_json";
      "formatted_body"?: string | Record<string, unknown>;
      "parts"?: Array<{
        "kind": string;
        "body": string;
        "format"?: "plain" | "markdown" | "prosemirror_json";
        "formatted_body"?: string | Record<string, unknown>;
        "parts"?: Array<{
          "kind": string;
          "body": string;
          "format"?: "plain" | "markdown" | "prosemirror_json";
          "formatted_body"?: string | Record<string, unknown>;
          "parts"?: Array<{
            "kind": string;
            "body": string;
            "format"?: "plain" | "markdown" | "prosemirror_json";
            "formatted_body"?: string | Record<string, unknown>;
            "parts"?: Array<{
              "kind": string;
              "body": string;
              "format"?: "plain" | "markdown" | "prosemirror_json";
              "formatted_body"?: string | Record<string, unknown>;
              "parts"?: Array<{
                "kind": string;
                "body": string;
                "format"?: "plain" | "markdown" | "prosemirror_json";
                "formatted_body"?: string | Record<string, unknown>;
                "parts"?: Array<{
                  "kind": string;
                  "body": string;
                  "format"?: "plain" | "markdown" | "prosemirror_json";
                  "formatted_body"?: string | Record<string, unknown>;
                  "parts"?: Array<{
                    "kind": string;
                    "body": string;
                    "format"?: "plain" | "markdown" | "prosemirror_json";
                    "formatted_body"?: string | Record<string, unknown>;
                    "parts"?: Array<{
                      "kind": string;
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
                        [key: string]: unknown;
                      }>;
                      "mentions"?: unknown[];
                      "audience_mentions"?: unknown[];
                      "attachments"?: Array<Record<string, unknown>>;
                      "reply_context"?: {
                        "message_ref"?: string;
                        "sender_actor_id"?: unknown;
                        "excerpt"?: string;
                        [key: string]: unknown;
                      };
                      [key: string]: unknown;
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
                          "principal_id": unknown;
                        };
                      } | {
                        "kind": "ghost";
                        "realm_ghost_id": {
                          "realm_id": unknown;
                          "ghost_id": unknown;
                        };
                      };
                      "excerpt"?: string;
                      [key: string]: unknown;
                    };
                    [key: string]: unknown;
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
                        "principal_id": string;
                      };
                    } | {
                      "kind": "ghost";
                      "realm_ghost_id": {
                        "realm_id": string;
                        "ghost_id": string;
                      };
                    };
                    "excerpt"?: string;
                    [key: string]: unknown;
                  };
                  [key: string]: unknown;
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
                      "principal_id": string;
                    };
                  } | {
                    "kind": "ghost";
                    "realm_ghost_id": {
                      "realm_id": string;
                      "ghost_id": string;
                    };
                  };
                  "excerpt"?: string;
                  [key: string]: unknown;
                };
                [key: string]: unknown;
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
                    "principal_id": string;
                  };
                } | {
                  "kind": "ghost";
                  "realm_ghost_id": {
                    "realm_id": string;
                    "ghost_id": string;
                  };
                };
                "excerpt"?: string;
                [key: string]: unknown;
              };
              [key: string]: unknown;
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
                  "principal_id": string;
                };
              } | {
                "kind": "ghost";
                "realm_ghost_id": {
                  "realm_id": string;
                  "ghost_id": string;
                };
              };
              "excerpt"?: string;
              [key: string]: unknown;
            };
            [key: string]: unknown;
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
                "principal_id": string;
              };
            } | {
              "kind": "ghost";
              "realm_ghost_id": {
                "realm_id": string;
                "ghost_id": string;
              };
            };
            "excerpt"?: string;
            [key: string]: unknown;
          };
          [key: string]: unknown;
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
              "principal_id": string;
            };
          } | {
            "kind": "ghost";
            "realm_ghost_id": {
              "realm_id": string;
              "ghost_id": string;
            };
          };
          "excerpt"?: string;
          [key: string]: unknown;
        };
        [key: string]: unknown;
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
        "excerpt"?: string;
        [key: string]: unknown;
      };
      [key: string]: unknown;
    };
    "metadata"?: {
      "fields"?: Record<string, unknown>;
      "sidecar_exchange_binding"?: {
        "schema": "ak.schema.sidecar_event_exchange_binding.v1";
        "exchange_id": string;
        "role": "request" | "user_facing_response" | "internal";
        "request_event_id"?: string;
        "completes_exchange"?: true;
        "coordinator_assignment_event_id"?: string;
        "request_context"?: {
          "source_track_ref": {
            "realm_id": string;
            "strand_id": string;
            "track_name": string;
          };
          "source_hlc": string;
          "client_order_key": string;
          "addressed_agent_ids": string[];
          "coordinator_agent_id"?: string;
          "source_checkpoint_anchor_id"?: string;
        };
      };
      [key: string]: unknown;
    };
  } | {
    "kind": "mls";
    "encrypted_content": {
      "version": "1.0";
      "content_type": string;
      "encryption_scheme": "ak.encryption.epoch_content_aead.v1";
      "encryption_context": {
        "epoch": string;
        "group_state_ref": string;
        "routing_context"?: {
          "target_ref": string;
          "routing_tag": string;
        };
        "content_key_salt": string;
        "root_ref": string;
        "key_commitment": string;
        "protection": {
          "root_refs": string[];
          "blob_refs": string[];
          "backup_refs": string[];
        };
      };
      "ciphertext": string;
    };
    "encrypted_metadata"?: {
      "version": "1.0";
      "content_type": string;
      "encryption_scheme": "ak.encryption.epoch_content_aead.v1";
      "encryption_context": {
        "epoch": string;
        "group_state_ref": string;
        "routing_context"?: {
          "target_ref": string;
          "routing_tag": string;
        };
        "content_key_salt": string;
        "root_ref": string;
        "key_commitment": string;
        "protection": {
          "root_refs": string[];
          "blob_refs": string[];
          "backup_refs": string[];
        };
      };
      "ciphertext": string;
    };
    "encryption_context": {
      "scheme": "ak.encryption.epoch_content_aead.v1";
      "effective_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_genesis";
      } | {
        "kind": "realm_control";
        "realm_id": string;
      } | {
        "kind": "sidecar_genesis";
      } | {
        "kind": "call";
        "parent_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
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
            "principal_id": string;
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
        "authorization_event_ref": string;
        "signature_key_base64url": string;
      };
      "outer_event_digest": string;
    };
  };
  "blob_refs"?: string[];
  "reply_to_id"?: string;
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
      "principal_id": string;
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
        "principal_id": string;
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
  "expected_state_digest"?: string;
  "expected_synthesis_commit_id"?: string | null;
};

/** `event-payload.schema.json#/$defs/strand_tracks_update_payload` — closed object schema. */
export type StrandTracksUpdatePayload = {
  "strand_id": string;
  "patch": Record<string, unknown>;
  "expected_state_digest"?: string;
};

/** `event-payload.schema.json#/$defs/actor_profile_update_payload` — closed object schema. */
export type ActorProfileUpdatePayload = {
  "actor_profile_id": string;
  "patch": Record<string, unknown>;
  "expected_state_digest"?: string;
  "expected_commit_id"?: string;
};

/** `event-payload.schema.json#/$defs/profile_realm_override_payload` — closed object schema. */
export type ProfileRealmOverridePayload = {
  "actor_profile_id": string;
  "target_realm_id": string;
  "patch": Record<string, unknown>;
  "expected_state_digest"?: string;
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
        "principal_id": string;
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
  "updated_at": string;
  "revision": {
    "commit_id": string;
    "stream_position": number;
  };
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
        "principal_id": string;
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
      "principal_id": string;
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
      "kind": "sidecar";
      "sidecar_id": string;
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
        "peer_id": {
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
            "principal_id": string;
          };
        } | {
          "kind": "ghost";
          "realm_ghost_id": {
            "realm_id": string;
            "ghost_id": string;
          };
        };
      };
      "source_stream_ref": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
      } | {
        "kind": "realm_control";
        "realm_id": string;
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
    "jws": string;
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
      "jws": string;
    };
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
      "principal_id": string;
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
        "principal_id": string;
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
  "request_event_ref"?: string;
  "request_message"?: string;
  "response_event_ref"?: string;
  "tombstone_event_ref"?: string;
  "next_prepare_input"?: {
    "contact_round_id": string;
    "version": number;
    "predecessor_event_ref": string;
  };
  "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "granted_by_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "bidirectional_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "effective_scopes"?: Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
  "direct_conversation"?: {
    "realm_id": string;
    "main_strand_id": string;
    "binding_event_ref": string;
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
        "principal_id": string;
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
      "binding_event_ref": string;
      "state": "found" | "suspended";
    };
  }>;
  "peer_endpoint"?: {
    "contact_event_ref": string;
    "device_id": string;
  };
};

/** `contact-operations.schema.json#/$defs/contact_request_request_body` — closed object schema. */
export type ContactRequestBody = {
  "phase": "prepare";
  "contact_operation_id": string;
  "idempotency_key": string;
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
        "principal_id": string;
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
  "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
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
        "proof_purpose": "subject_locator_authorization" | "recipient_service_acceptance";
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        };
      }>;
    };
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "requester_member_ref": string;
    "target_member_ref": string;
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
        "source_refs": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoked_at": string;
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
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "kind": "detached_jws";
        "verification_method": string;
        "payload_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "jws": string;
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
  "message"?: string;
} | {
  "phase": "commit";
  "contact_operation_id": string;
  "idempotency_key": string;
  "reservation_handle": string;
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.contact.requested";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_accept_request_body` — closed object schema. */
export type ContactRespondRequestBody = {
  "phase": "prepare";
  "contact_operation_id": string;
  "idempotency_key": string;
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
        "principal_id": string;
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
  "request_event_ref": string;
  "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
} | {
  "phase": "commit";
  "contact_operation_id": string;
  "idempotency_key": string;
  "reservation_handle": string;
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.contact.accepted";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_reject_request_body` — closed object schema. */
export type ContactRejectRequestBody = {
  "phase": "prepare";
  "contact_operation_id": string;
  "idempotency_key": string;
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
        "principal_id": string;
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
  "request_event_ref": string;
  "action": "reject";
} | {
  "phase": "commit";
  "contact_operation_id": string;
  "idempotency_key": string;
  "reservation_handle": string;
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.contact.rejected";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_tombstone_request_body` — closed object schema. */
export type ContactTombstoneRequestBody = {
  "phase": "prepare";
  "contact_operation_id": string;
  "idempotency_key": string;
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
        "principal_id": string;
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
  "contact_round_id": string;
  "version": number;
  "predecessor_event_ref": string;
  "block_peer": boolean;
} | {
  "phase": "commit";
  "contact_operation_id": string;
  "idempotency_key": string;
  "reservation_handle": string;
  "signed_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.contact.tombstone";
    [key: string]: unknown;
  };
};

/** `contact-operations.schema.json#/$defs/contact_operation_response_body` — closed object schema. */
export type ContactOperationResponseBody = {
  "status": "prepared";
  "operation_kind": "request";
  "contact_operation_id": string;
  "reservation_handle": string;
  "expires_at": string;
  "event_draft": {
    "unsigned_event_base64url": string;
    "event_digest": string;
  };
} | {
  "status": "prepared";
  "operation_kind": "response";
  "contact_operation_id": string;
  "reservation_handle": string;
  "expires_at": string;
  "event_draft": {
    "unsigned_event_base64url": string;
    "event_digest": string;
  };
} | {
  "status": "prepared";
  "operation_kind": "reject";
  "contact_operation_id": string;
  "reservation_handle": string;
  "expires_at": string;
  "event_draft": {
    "unsigned_event_base64url": string;
    "event_digest": string;
  };
} | {
  "status": "prepared";
  "operation_kind": "scope_update";
  "contact_operation_id": string;
  "reservation_handle": string;
  "expires_at": string;
  "event_draft": {
    "unsigned_event_base64url": string;
    "event_digest": string;
  };
} | {
  "status": "prepared";
  "operation_kind": "tombstone";
  "contact_operation_id": string;
  "reservation_handle": string;
  "expires_at": string;
  "event_draft": {
    "unsigned_event_base64url": string;
    "event_digest": string;
  };
} | {
  "status": "accepted";
  "operation_kind": "request";
  "contact_operation_id": string;
  "request_acceptance_receipt": {
    "core": {
      "trust_domain_id": string;
      "holder": {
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
            "principal_id": string;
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
            "principal_id": string;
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
      "initial_contact_round_id"?: string;
      "version": number;
      "predecessor_event_ref"?: string;
      "request_event_ref": string;
      "producer_signer": {
        "verification_method": string;
        "public_key_base64url": string;
      } | {
        "verification_method": string;
        "public_key_base64url": string;
        "delegated_actor_did": string;
      };
      "source_checkpoint": string;
      "accepted_at": string;
      "issuer_id": string;
    };
    "receipt_digest": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
} | {
  "status": "accepted";
  "operation_kind": "response";
  "contact_operation_id": string;
  "normal_response_acceptance_receipt": {
    "trust_domain_id": string;
    "initial_contact_round_id"?: string;
    "version": number;
    "predecessor_event_ref"?: string;
    "contact_round_id": string;
    "request_receipt": {
      "core": {
        "trust_domain_id": string;
        "holder": {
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
              "principal_id": string;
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
              "principal_id": string;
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
        "initial_contact_round_id"?: string;
        "version": number;
        "predecessor_event_ref"?: string;
        "request_event_ref": string;
        "producer_signer": {
          "verification_method": string;
          "public_key_base64url": string;
        } | {
          "verification_method": string;
          "public_key_base64url": string;
          "delegated_actor_did": string;
        };
        "source_checkpoint": string;
        "accepted_at": string;
        "issuer_id": string;
      };
      "receipt_digest": string;
      "signature": {
        "verification_method": string;
        "created_at": string;
        "jws": string;
      };
    };
    "response_event_ref": string;
    "producer_signer": {
      "verification_method": string;
      "public_key_base64url": string;
    } | {
      "verification_method": string;
      "public_key_base64url": string;
      "delegated_actor_did": string;
    };
    "outgoing_slot_absence_digest": string;
    "accepted_at": string;
    "issuer_id": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
  "lineage": {
    "trust_domain_id": string;
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "version": number;
    "predecessor_event_ref"?: string;
    "event_ref": string;
    "producer_signer": {
      "verification_method": string;
      "public_key_base64url": string;
    } | {
      "verification_method": string;
      "public_key_base64url": string;
      "delegated_actor_did": string;
    };
    "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
    "accepted_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
  "current_proof": {
    "trust_domain_id": string;
    "holder": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer_id": string;
    "head_event_ref": string;
    "version": number;
    "scope_instances": Array<{
      "contact_scope": "invite" | "direct_message" | "voice_call" | "video_call" | "presence";
      "grant_event_ref": string;
    }>;
    "closed_round"?: {
      "contact_round_id": string;
      "operation": {
        "kind": "tombstone";
        "signed_event": {
          "event_id": string;
          "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
          "scope_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "sidecar";
            "sidecar_id": string;
          } | {
            "kind": "realm_genesis";
          } | {
            "kind": "realm_control";
            "realm_id": string;
          } | {
            "kind": "sidecar_genesis";
          } | {
            "kind": "call";
            "parent_scope": {
              "kind": "realm";
              "realm_id": string;
            } | {
              "kind": "sidecar";
              "sidecar_id": string;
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
              "principal_id": string;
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
              "principal_id": string;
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
            "network_id"?: string;
            "instance_id"?: string;
            "user_id"?: string;
            "location_id"?: string;
            "event_id"?: string;
            "external_id"?: string;
            "uri"?: string;
            [key: string]: unknown;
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
            "kind": "detached_jws";
            "verification_method": string;
            "event_digest": string;
            "created_at": string;
            "domain"?: string;
            "audience"?: string | string[];
            "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
            "jws": string;
          };
        } & {
          "kind": "ak.contact.tombstone";
          [key: string]: unknown;
        };
        "lineage": {
          "trust_domain_id": string;
          "initial_contact_round_id"?: string;
          "contact_round_id"?: string;
          "issuer": {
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
                "principal_id": string;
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
                "principal_id": string;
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
          "version": number;
          "predecessor_event_ref"?: string;
          "event_ref": string;
          "producer_signer": {
            "verification_method": string;
            "public_key_base64url": string;
          } | {
            "verification_method": string;
            "public_key_base64url": string;
            "delegated_actor_did": string;
          };
          "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
          "accepted_at": string;
          "signature": {
            "verification_method": string;
            "created_at": string;
            "jws": string;
          };
        };
      };
    };
    "issued_at": string;
    "cache_expires_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
} | {
  "status": "accepted";
  "operation_kind": "reject";
  "contact_operation_id": string;
  "reject_acceptance_receipt": {
    "trust_domain_id": string;
    "initial_contact_round_id"?: string;
    "version": number;
    "predecessor_event_ref"?: string;
    "request_receipt": {
      "core": {
        "trust_domain_id": string;
        "holder": {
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
              "principal_id": string;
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
              "principal_id": string;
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
        "initial_contact_round_id"?: string;
        "version": number;
        "predecessor_event_ref"?: string;
        "request_event_ref": string;
        "producer_signer": {
          "verification_method": string;
          "public_key_base64url": string;
        } | {
          "verification_method": string;
          "public_key_base64url": string;
          "delegated_actor_did": string;
        };
        "source_checkpoint": string;
        "accepted_at": string;
        "issuer_id": string;
      };
      "receipt_digest": string;
      "signature": {
        "verification_method": string;
        "created_at": string;
        "jws": string;
      };
    };
    "reject_event_ref": string;
    "producer_signer": {
      "verification_method": string;
      "public_key_base64url": string;
    } | {
      "verification_method": string;
      "public_key_base64url": string;
      "delegated_actor_did": string;
    };
    "accepted_at": string;
    "issuer_id": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
} | {
  "status": "accepted";
  "operation_kind": "scope_update";
  "contact_operation_id": string;
  "lineage": {
    "trust_domain_id": string;
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "version": number;
    "predecessor_event_ref"?: string;
    "event_ref": string;
    "producer_signer": {
      "verification_method": string;
      "public_key_base64url": string;
    } | {
      "verification_method": string;
      "public_key_base64url": string;
      "delegated_actor_did": string;
    };
    "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
    "accepted_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
  "current_proof": {
    "trust_domain_id": string;
    "holder": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer_id": string;
    "head_event_ref": string;
    "version": number;
    "scope_instances": Array<{
      "contact_scope": "invite" | "direct_message" | "voice_call" | "video_call" | "presence";
      "grant_event_ref": string;
    }>;
    "closed_round"?: {
      "contact_round_id": string;
      "operation": {
        "kind": "tombstone";
        "signed_event": {
          "event_id": string;
          "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
          "scope_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "sidecar";
            "sidecar_id": string;
          } | {
            "kind": "realm_genesis";
          } | {
            "kind": "realm_control";
            "realm_id": string;
          } | {
            "kind": "sidecar_genesis";
          } | {
            "kind": "call";
            "parent_scope": {
              "kind": "realm";
              "realm_id": string;
            } | {
              "kind": "sidecar";
              "sidecar_id": string;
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
              "principal_id": string;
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
              "principal_id": string;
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
            "network_id"?: string;
            "instance_id"?: string;
            "user_id"?: string;
            "location_id"?: string;
            "event_id"?: string;
            "external_id"?: string;
            "uri"?: string;
            [key: string]: unknown;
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
            "kind": "detached_jws";
            "verification_method": string;
            "event_digest": string;
            "created_at": string;
            "domain"?: string;
            "audience"?: string | string[];
            "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
            "jws": string;
          };
        } & {
          "kind": "ak.contact.tombstone";
          [key: string]: unknown;
        };
        "lineage": {
          "trust_domain_id": string;
          "initial_contact_round_id"?: string;
          "contact_round_id"?: string;
          "issuer": {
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
                "principal_id": string;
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
                "principal_id": string;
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
          "version": number;
          "predecessor_event_ref"?: string;
          "event_ref": string;
          "producer_signer": {
            "verification_method": string;
            "public_key_base64url": string;
          } | {
            "verification_method": string;
            "public_key_base64url": string;
            "delegated_actor_did": string;
          };
          "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
          "accepted_at": string;
          "signature": {
            "verification_method": string;
            "created_at": string;
            "jws": string;
          };
        };
      };
    };
    "issued_at": string;
    "cache_expires_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
} | {
  "status": "accepted";
  "operation_kind": "tombstone";
  "contact_operation_id": string;
  "lineage": {
    "trust_domain_id": string;
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "version": number;
    "predecessor_event_ref"?: string;
    "event_ref": string;
    "producer_signer": {
      "verification_method": string;
      "public_key_base64url": string;
    } | {
      "verification_method": string;
      "public_key_base64url": string;
      "delegated_actor_did": string;
    };
    "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
    "accepted_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
  "current_proof": {
    "trust_domain_id": string;
    "holder": {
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
          "principal_id": string;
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
          "principal_id": string;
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
    "initial_contact_round_id"?: string;
    "contact_round_id"?: string;
    "issuer_id": string;
    "head_event_ref": string;
    "version": number;
    "scope_instances": Array<{
      "contact_scope": "invite" | "direct_message" | "voice_call" | "video_call" | "presence";
      "grant_event_ref": string;
    }>;
    "closed_round"?: {
      "contact_round_id": string;
      "operation": {
        "kind": "tombstone";
        "signed_event": {
          "event_id": string;
          "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
          "scope_ref": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "sidecar";
            "sidecar_id": string;
          } | {
            "kind": "realm_genesis";
          } | {
            "kind": "realm_control";
            "realm_id": string;
          } | {
            "kind": "sidecar_genesis";
          } | {
            "kind": "call";
            "parent_scope": {
              "kind": "realm";
              "realm_id": string;
            } | {
              "kind": "sidecar";
              "sidecar_id": string;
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
              "principal_id": string;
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
              "principal_id": string;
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
            "network_id"?: string;
            "instance_id"?: string;
            "user_id"?: string;
            "location_id"?: string;
            "event_id"?: string;
            "external_id"?: string;
            "uri"?: string;
            [key: string]: unknown;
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
            "kind": "detached_jws";
            "verification_method": string;
            "event_digest": string;
            "created_at": string;
            "domain"?: string;
            "audience"?: string | string[];
            "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
            "jws": string;
          };
        } & {
          "kind": "ak.contact.tombstone";
          [key: string]: unknown;
        };
        "lineage": {
          "trust_domain_id": string;
          "initial_contact_round_id"?: string;
          "contact_round_id"?: string;
          "issuer": {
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
                "principal_id": string;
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
                "principal_id": string;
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
          "version": number;
          "predecessor_event_ref"?: string;
          "event_ref": string;
          "producer_signer": {
            "verification_method": string;
            "public_key_base64url": string;
          } | {
            "verification_method": string;
            "public_key_base64url": string;
            "delegated_actor_did": string;
          };
          "granted_to_peer_scopes": Array<"invite" | "direct_message" | "voice_call" | "video_call" | "presence">;
          "accepted_at": string;
          "signature": {
            "verification_method": string;
            "created_at": string;
            "jws": string;
          };
        };
      };
    };
    "issued_at": string;
    "cache_expires_at": string;
    "signature": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
} | {
  "status": "failed";
  "operation_kind": "request" | "response" | "reject" | "scope_update" | "tombstone";
  "contact_operation_id": string;
  "reason": "contact_idempotency_conflict" | "contact_round_conflict" | "contact_lineage_conflict" | "contact_terminal" | "contact_scope_stale";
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
    "principal_id": string;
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
export type SidecarEnsureRequestBody = {
  "idempotency_key": string;
  "create_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.sidecar.create";
    [key: string]: unknown;
  };
  "context_attach_event": {
    "event_id": string;
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  } & {
    "kind": "ak.sidecar.context.attach";
    [key: string]: unknown;
  };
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
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
  }>;
} | {
  "outcome": "existing";
  "existing": {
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
      "encryption_mode": "mls_required" | "plaintext_allowed";
    };
    "mls_context"?: {
      "participant_authority_digest": string;
      "mls_group_id": string;
      "epoch": string;
      "genesis_event_ref": string;
      "current_controller_device_ready": boolean;
    };
    "access_readiness": "opening" | "key_material_pending" | "epoch_update_required" | "ready" | "failed";
    "participant_authority": {
      "domain": "ak.sidecar.participant_authority.v1";
      "sidecar_id": string;
      "source_realm_id": string;
      "controller_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "controller_join_event_ref": string;
      "desired_agents": Array<{
        "agent_account_id": {
          "principal_id": string;
          "station_id": string;
        };
        "agent_join_event_ref": string;
        "admission_generation": string;
      }>;
    };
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
      "authorization_event_ref": string;
      "history_floor": number;
    }>;
  };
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
  "expected_server_revision": number;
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
};

/** `service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitResponseBody` — closed object schema. */
export type ActorPrivateEventSubmitResponseBody = {
  "event_kind": "ak.device.push_route";
  "accepted_event_id": string;
  "revision": number;
} | {
  "event_kind": "ak.agent.action_reject" | "ak.agent.action_request";
  "accepted_event_id": string;
} | {
  "event_kind": "ak.account_data.set";
  "accepted_event_id": string;
  "revision": number;
  "updated_at": string;
} | {
  "event_kind": "ak.read_cursor.advance";
  "accepted_event_id": string;
  "marker": {
    "realm_id": string;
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
        "principal_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "device_id": string;
    "read_scope": {
      "kind": "realm" | "space" | "strand" | "thread";
      "container_ref"?: string;
      "track_name"?: string;
    };
    "position": {
      "event_id": string;
      "hlc": string;
    };
    "updated_at": string;
  };
} | {
  "event_kind": "ak.agent.participation.set";
  "accepted_event_id": string;
  "revision": number;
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
    "encryption_mode": "mls_required" | "plaintext_allowed";
  };
  "mls_context"?: {
    "participant_authority_digest": string;
    "mls_group_id": string;
    "epoch": string;
    "genesis_event_ref": string;
    "current_controller_device_ready": boolean;
  };
  "access_readiness": "opening" | "key_material_pending" | "epoch_update_required" | "ready" | "failed";
  "participant_authority": {
    "domain": "ak.sidecar.participant_authority.v1";
    "sidecar_id": string;
    "source_realm_id": string;
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_join_event_ref": string;
    "desired_agents": Array<{
      "agent_account_id": {
        "principal_id": string;
        "station_id": string;
      };
      "agent_join_event_ref": string;
      "admission_generation": string;
    }>;
  };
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
    "authorization_event_ref": string;
    "history_floor": number;
  }>;
};

/** `sidecar-exchange-projection.schema.json` — closed object schema. */
export type SidecarExchangeProjection = {
  "schema": "ak.schema.sidecar_exchange_projection.v1";
  "controller_account_id": {
    "principal_id": string;
    "station_id": string;
  };
  "sidecar_id": string;
  "exchange_id": string;
  "source_track_ref": {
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
  "capability_grant_refs"?: string[];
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
      "principal_id": string;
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
  "strand_id"?: string;
  "realm_id"?: string;
  "member_id": {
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
      "principal_id": string;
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
    "gate_id": string;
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
        "principal_id": string;
      };
    } | {
      "kind": "ghost";
      "realm_ghost_id": {
        "realm_id": string;
        "ghost_id": string;
      };
    };
    "policy_digest": string;
    "created_at": string;
    "challenge_kind"?: "captcha" | "pow" | "attested_human" | "idp_oidc";
    "challenge_id"?: string;
    "issuer_id"?: string;
    "claims"?: string[];
    "proofs": Array<{
      "kind": "detached_jws";
      "verification_method": string;
      "payload_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
      "jws": string;
    }>;
  }>;
  "reason"?: string;
  "membership_cause"?: "controller_membership_ended";
  "agent_controller_binding"?: {
    "controller_account_id": {
      "principal_id": string;
      "station_id": string;
    };
    "controller_membership_generation_ref": string;
    "controller_terminal_event_ref"?: string;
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
  "title": string;
  "summary"?: string;
  "security_class"?: "standard" | "high_assurance";
  "trust_domain": string;
  "owning_organization_ids"?: string[];
  "schema_refs": string[];
  "fields"?: {
    "purpose"?: "principal_control" | "agent_control";
    "collaboration_role"?: "direct_conversation";
    [key: string]: unknown;
  };
  "policy_id"?: string;
  "preview_policy_id"?: string;
  "default_strand_id"?: string | null;
  "default_discoverability": "public" | "listed" | "restricted" | "unlisted" | "invite_only" | "secret";
  "default_join_rule": "public" | "invite" | "knock" | "restricted" | "knock_restricted" | "closed";
  "history_access": "since_join" | "all_history_for_current_members";
  "encryption_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1";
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
      "principal_id": string;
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
      "principal_id": string;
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
  "purpose": "collaboration" | "direct_conversation" | "principal_control" | "agent_control";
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
  "initial_encryption_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1";
  "initial_discoverability": "public" | "listed" | "restricted" | "unlisted" | "invite_only" | "secret";
};

/** `space.schema.json` — closed object schema. */
export type SpaceObject = {
  "id"?: string;
  "schema": "ak.schema.space.v1";
  "realm_id": string;
  "parent_space_id"?: string;
  "kind": string;
  "rank"?: string;
  "schema_refs"?: string[];
  "title"?: string;
  "summary"?: string;
  "labels"?: string[];
  "fields"?: {
    "max_active_strand_count"?: number;
    "active_strand_count_enforcement"?: "warn" | "reject" | "require_review";
    [key: string]: unknown;
  };
  "avatar_blob_ref"?: string;
  "encrypted_metadata"?: {
    "version": "1.0";
    "content_type": string;
    "encryption_scheme": "ak.encryption.epoch_content_aead.v1";
    "encryption_context": {
      "epoch": string;
      "group_state_ref": string;
      "routing_context"?: {
        "target_ref": string;
        "routing_tag": string;
      };
      "content_key_salt": string;
      "root_ref": string;
      "key_commitment": string;
      "protection": {
        "root_refs": string[];
        "blob_refs": string[];
        "backup_refs": string[];
      };
    };
    "ciphertext": string;
  };
  "state"?: "active" | "archived" | "tombstoned";
  "state_changed_at"?: string;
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
      "principal_id": string;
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
      "principal_id": string;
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

/** `capability-grant.schema.json` — closed object schema. */
export type CapabilityGrantObject = {
  "id": string;
  "schema": "ak.schema.capability.v1";
  "realm_id"?: string;
  "issuer_id": {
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
      "principal_id": string;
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
      "principal_id": string;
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
    [key: string]: unknown;
  };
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
        "principal_id": string;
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
    "match_scope"?: "exact" | "realm_wide";
    "realm_ghost_id"?: {
      "realm_id": string;
      "ghost_id": string;
    };
  }>;
  "constraints"?: Array<{
    "constraint_id"?: string;
    "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
    "effect": "allow" | "deny" | "quarantine" | "require_review";
    "evaluation_class"?: "stateless" | "grant_local" | "realm_state" | "external";
    "constraint_subkind"?: "claim" | "approval" | "accountability" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
    "applies_to_actions"?: string[];
    "not_before"?: string;
    "expires_at"?: string;
    "recurrence"?: {
      "frequency"?: "daily" | "weekly" | "monthly" | "custom";
      "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
      "window_start"?: string;
      "window_end"?: string;
      "timezone"?: string;
      [key: string]: unknown;
    };
    "max_duration_ms"?: number;
    "max_session_duration_ms"?: number;
    "expires_after_ms"?: number;
    "message_edit_window_ms"?: number;
    "message_redact_window_ms"?: number;
    "redact_after_window_allowed"?: boolean;
    "condition"?: {
      "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
      [key: string]: unknown;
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
    "allowed_session_ids"?: string[];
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
    "authority_path_ids"?: string[];
    "authority_regrant_allowed"?: boolean;
    "authority_scope"?: "narrowing_only" | "same_scope" | "custom";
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
        "principal_id": string;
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
      "instance_id": unknown;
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
    "approval_mode"?: "before_commit";
    "approval_principal_ids"?: string[];
    "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
    "timeout_ms"?: number;
    "approval_threshold"?: "majority" | "unanimous" | number;
    "accountability_required"?: boolean;
    "guardian_approval_required"?: boolean;
    "controller_approval_required"?: boolean;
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
    "allowed_managed_actor_roles"?: Array<"bot" | "ghost">;
    "grantee_join_commit_id"?: string;
  }>;
  "issued_at": string;
  "status": "active" | "revoked" | "relinquished";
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
      "principal_id": string;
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
      "principal_id": string;
    };
  } | {
    "kind": "ghost";
    "realm_ghost_id": {
      "realm_id": string;
      "ghost_id": string;
    };
  };
  "revoked_at"?: string;
  "issuer_authority_refs": Array<{
    "kind": "grant";
    "grant_id": string;
  } | {
    "kind": "realm_root";
    "realm_id": string;
    "authority_event_ref": string;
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
    "authority_event_ref": string;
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
};

/** `event-payload.schema.json#/$defs/capability_grant_payload` — closed object schema. */
export type CapabilityGrantPayload = {
  "grant": {
    "schema": "ak.schema.capability.v1";
    "realm_id"?: string;
    "issuer_id": {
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
        "principal_id": string;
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
        "principal_id": string;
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
      [key: string]: unknown;
    };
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
          "principal_id": string;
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
      "match_scope"?: "exact" | "realm_wide";
      "realm_ghost_id"?: {
        "realm_id": string;
        "ghost_id": string;
      };
    }>;
    "constraints"?: Array<{
      "constraint_id"?: string;
      "constraint_kind": "temporal" | "field_access" | "kind_restriction" | "scope_limitation" | "authority_control" | "quota" | "claim_based" | "confidentiality";
      "effect": "allow" | "deny" | "quarantine" | "require_review";
      "evaluation_class"?: "stateless" | "grant_local" | "realm_state" | "external";
      "constraint_subkind"?: "claim" | "approval" | "accountability" | "rate" | "resource" | "encryption" | "visibility" | "window" | "edit_window" | "redact_window" | "session" | "applet_authority";
      "applies_to_actions"?: string[];
      "not_before"?: string;
      "expires_at"?: string;
      "recurrence"?: {
        "frequency"?: "daily" | "weekly" | "monthly" | "custom";
        "days"?: Array<"mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun">;
        "window_start"?: string;
        "window_end"?: string;
        "timezone"?: string;
        [key: string]: unknown;
      };
      "max_duration_ms"?: number;
      "max_session_duration_ms"?: number;
      "expires_after_ms"?: number;
      "message_edit_window_ms"?: number;
      "message_redact_window_ms"?: number;
      "redact_after_window_allowed"?: boolean;
      "condition"?: {
        "kind": "object_is_owned_by_actor" | "actor_is_assignee" | "actor_is_controller" | "object_is_unencrypted" | "object_is_encrypted" | "always" | "never";
        [key: string]: unknown;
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
      "allowed_session_ids"?: string[];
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
      "authority_path_ids"?: string[];
      "authority_regrant_allowed"?: boolean;
      "authority_scope"?: "narrowing_only" | "same_scope" | "custom";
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
          "principal_id": string;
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
        "instance_id": unknown;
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
      "approval_mode"?: "before_commit";
      "approval_principal_ids"?: string[];
      "approval_relation"?: "responsible" | "controller" | "guardian" | "realm_admin" | "custom";
      "timeout_ms"?: number;
      "approval_threshold"?: "majority" | "unanimous" | number;
      "accountability_required"?: boolean;
      "guardian_approval_required"?: boolean;
      "controller_approval_required"?: boolean;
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
      "allowed_managed_actor_roles"?: Array<"bot" | "ghost">;
      "grantee_join_commit_id"?: string;
    }>;
    "issued_at": string;
    "issuer_authority_refs": Array<{
      "kind": "grant";
      "grant_id": string;
    } | {
      "kind": "realm_root";
      "realm_id": string;
      "authority_event_ref": string;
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
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
    };
  };
  "invite_commit": {
    "commit_id": string;
    "stream_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_control";
      "realm_id": string;
    };
    "stream_position": number;
    "previous_commit_ref": string | null;
    "event_ref": string;
    "governance_generation": string;
    "authority_ref": string;
    "committed_at": string;
    "producer_signer_fact_digest"?: string;
    "signature": {
      "context": "ak.stream_commit_signature.v1";
      "signature_algorithm": "Ed25519";
      "verification_method": string;
      "signed_digest": string;
      "created_at": string;
      "signature": string;
    };
  };
  "producer_signer_fact"?: {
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
          "kind": "sidecar";
          "sidecar_id": string;
        } | {
          "kind": "realm_control";
          "realm_id": string;
        };
        "stream_position": number;
      };
      "revision": {
        "commit_id": string;
        "stream_position": number;
      };
      "governance_generation": string;
    };
    "accepted_at": string;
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
        "proof_purpose": "subject_locator_authorization" | "recipient_service_acceptance";
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        };
      }>;
    };
  } | {
    "kind": "consent_grant";
    "consent_grant_ref": string;
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "inviter_member_ref": string;
    "invitee_member_ref": string;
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
        "source_refs": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoked_at": string;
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
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "kind": "detached_jws";
        "verification_method": string;
        "payload_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "jws": string;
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
  "idempotency_key": string;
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
  "invite_event_id": string;
  "invite_address": {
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
        "proof_purpose": "subject_locator_authorization" | "recipient_service_acceptance";
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        };
      }>;
    };
  } | {
    "kind": "consent_grant";
    "consent_grant_ref": string;
  } | {
    "kind": "shared_realm";
    "realm_id": string;
    "inviter_member_ref": string;
    "invitee_member_ref": string;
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
        "source_refs": string[];
        "proofs": unknown[];
      };
      "status": "pending" | "verified" | "revoked";
      "evaluated_at": string;
      "verifier_id": string;
      "verified_at": string | null;
      "revocation": {
        "schema": "ak.schema.handle_claim_revocation.v1";
        "claim_digest": string;
        "revoked_at": string;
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
        "proof": {
          "kind": "detached_jws";
          "verification_method": string;
          "payload_digest": string;
          "created_at": string;
          "domain"?: string;
          "audience"?: string | string[];
          "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
          "jws": string;
        } & {
          "domain": "ak.handle_claim_revocation.v1";
          "proof_purpose": "revocation_authorization";
          [key: string]: unknown;
        };
      } | null;
      "cache_expires_at": string;
      "status_proof": {
        "kind": "detached_jws";
        "verification_method": string;
        "payload_digest": string;
        "created_at": string;
        "domain"?: string;
        "audience"?: string | string[];
        "proof_purpose"?: "issuer_attestation" | "holder_acceptance" | "status_attestation" | "revocation_authorization" | "governance_authorization";
        "jws": string;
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
  "idempotency_key": string;
};

/** `stream-commit.schema.json#/$defs/stream_head` — closed object schema. */
export type CommitStreamHead = {
  "stream_ref": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "sidecar";
    "sidecar_id": string;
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
    "kind": "ak.account_data.set" | "ak.agent.action_approve" | "ak.agent.action_reject" | "ak.agent.action_request" | "ak.agent.interaction.set" | "ak.agent.key.authorize" | "ak.agent.key.revoke" | "ak.agent.participation.set" | "ak.agent.provision" | "ak.applet.bridge_error" | "ak.applet.registration" | "ak.audit.accessed" | "ak.audit.erasure_receipt" | "ak.call.create" | "ak.call.recording.start" | "ak.call.state" | "ak.capability.grant" | "ak.capability.relinquish" | "ak.capability.revoke" | "ak.consent.replace" | "ak.contact.accepted" | "ak.contact.rejected" | "ak.contact.requested" | "ak.contact.scope.update" | "ak.contact.tombstone" | "ak.device.authorize" | "ak.device.push_route" | "ak.device.reanchor" | "ak.device.revoke" | "ak.direct_conversation.bound" | "ak.identity.accountability_grant" | "ak.identity.resolution.update" | "ak.invite.accept" | "ak.invite.cancel" | "ak.invite.create" | "ak.invite.revoke" | "ak.key_backup.active_series" | "ak.member.identity.update" | "ak.member.state" | "ak.message.create" | "ak.message.redact" | "ak.message.revise" | "ak.mimi.room_binding" | "ak.mls.commit" | "ak.mls.genesis" | "ak.mls.history_grant" | "ak.mls.history_recovery" | "ak.mls.history_request" | "ak.moderation.decision" | "ak.moderation.decision.lift" | "ak.moderation.review.resolve" | "ak.pin.add" | "ak.pin.remove" | "ak.pin.reorder" | "ak.policy.action" | "ak.policy.set" | "ak.poll.close" | "ak.profile.create" | "ak.profile.realm_override" | "ak.profile.update" | "ak.reaction.add" | "ak.reaction.remove" | "ak.read_cursor.advance" | "ak.realm.actor.control.reset" | "ak.realm.actor.control.update" | "ak.realm.actor.create" | "ak.realm.actor.devices.reset" | "ak.realm.actor.manager.change" | "ak.realm.actor.recovery.begin" | "ak.realm.actor.recovery.set" | "ak.realm.actor.status.set" | "ak.realm.alias" | "ak.realm.archive" | "ak.realm.asset_privacy_policy" | "ak.realm.authority.reset" | "ak.realm.create" | "ak.realm.discovery" | "ak.realm.freeze" | "ak.realm.ghost.create" | "ak.realm.ghost.profile.update" | "ak.realm.ghost.status.set" | "ak.realm.governance_station.change" | "ak.realm.history_access" | "ak.realm.join_rule" | "ak.realm.link" | "ak.realm.media_service" | "ak.realm.organization" | "ak.realm.owner.transfer" | "ak.realm.plaintext_visible_services" | "ak.realm.policy_bundle" | "ak.realm.preview_policy" | "ak.realm.profile" | "ak.realm.restore" | "ak.realm.schema" | "ak.realm.search_policy" | "ak.realm.set_default_strand" | "ak.realm.tombstone" | "ak.realm.unfreeze" | "ak.realm_invite_link.accept" | "ak.realm_invite_link.create" | "ak.realm_invite_link.revoke" | "ak.redaction" | "ak.relation.create" | "ak.relation.replace" | "ak.relation.tombstone" | "ak.relation.update" | "ak.rsvp.set" | "ak.schema.define" | "ak.scope.read_receipt_policy" | "ak.self.agent.deactivate" | "ak.self.agent.pause" | "ak.self.agent.resume" | "ak.sidecar.audience.confirm" | "ak.sidecar.context.attach" | "ak.sidecar.create" | "ak.sidecar.endpoint.confirm" | "ak.sidecar.exchange.control" | "ak.sidecar.permission.set" | "ak.space.archive" | "ak.space.create" | "ak.space.parent" | "ak.space.rebalance_ranks" | "ak.space.restore" | "ak.space.tombstone" | "ak.space.update" | "ak.strand.archive" | "ak.strand.create" | "ak.strand.move" | "ak.strand.reorder" | "ak.strand.restore" | "ak.strand.stage.set" | "ak.strand.tracks.update" | "ak.strand.update" | "ak.strand.watch.set";
    "scope_ref": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    } | {
      "kind": "realm_genesis";
    } | {
      "kind": "realm_control";
      "realm_id": string;
    } | {
      "kind": "sidecar_genesis";
    } | {
      "kind": "call";
      "parent_scope": {
        "kind": "realm";
        "realm_id": string;
      } | {
        "kind": "sidecar";
        "sidecar_id": string;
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
        "principal_id": string;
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
        "principal_id": string;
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
      "network_id"?: string;
      "instance_id"?: string;
      "user_id"?: string;
      "location_id"?: string;
      "event_id"?: string;
      "external_id"?: string;
      "uri"?: string;
      [key: string]: unknown;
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
      "kind": "detached_jws";
      "verification_method": string;
      "event_digest": string;
      "created_at": string;
      "domain"?: string;
      "audience"?: string | string[];
      "proof_purpose"?: "issuer_attestation" | "holder_acceptance";
      "jws": string;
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
        "request_id": string;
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
          "principal_id": string;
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
      "kind": "detached_jws";
      "verification_method": string;
      "jws": string;
    };
  }>;
  "mls_join_admission_receipt"?: {
    "commitment": {
      "reservation": {
        "admission_id": string;
        "join_event_ref": string;
        "join_event_envelope_digest": string;
        "realm_id": string;
        "effective_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
        };
        "mls_group_id": string;
        "governance_generation": string;
        "base_group_state_ref": string;
        "previous_epoch": string;
        "key_access_revision": string;
        "cipher_suite": string;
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
              "principal_id": string;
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
          "authorization_event_ref": string;
          "verification_method": string;
        };
        "committer": {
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
              "principal_id": string;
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
          "authorization_event_ref": string;
          "verification_method": string;
        };
        "successor": {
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
              "principal_id": string;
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
          "authorization_event_ref": string;
          "verification_method": string;
        };
        "issuer_station_id": string;
        "issued_at": string;
        "expires_at": string;
        "post_join_claim_max_count"?: 1;
        "signature": {
          "kid": string;
          "signature_algorithm"?: "Ed25519";
          "signature": string;
        };
      };
      "claim_attestation"?: {
        "issuer_station_id": string;
        "source_station_id": string;
        "claim_request_id": string;
        "request_digest": string;
        "claim_id": string;
        "intended_scope": {
          "kind": "realm";
          "realm_id": string;
        } | {
          "kind": "sidecar";
          "sidecar_id": string;
        } | {
          "kind": "call";
          "parent_scope": {
            "kind": "realm";
            "realm_id": string;
          } | {
            "kind": "sidecar";
            "sidecar_id": string;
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
            "principal_id": string;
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
            "principal_id": string;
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
        "authorization_event_ref": string;
        "keypackage_ref": string;
        "leaf_signature_key_base64url": string;
        "claim_authority_ref"?: string;
        "claimed_at": string;
        "expires_at": string;
        "signature": {
          "kid": string;
          "signature_algorithm"?: "Ed25519";
          "signature": string;
        };
        "leaf_allocation_digest"?: string;
      };
      "signature": {
        "kid": string;
        "signature_algorithm"?: "Ed25519";
        "signature": string;
      };
    };
    "issued_at": string;
    "signature": {
      "kid": string;
      "signature_algorithm"?: "Ed25519";
      "signature": string;
    };
  };
  "membership_compensation_delegation"?: {
    "delegation_id": string;
    "core": unknown;
    "proof": {
      "verification_method": string;
      "created_at": string;
      "jws": string;
    };
  };
  "mls_group_state_material"?: {
    "group_info_base64url": string;
    "ratchet_tree_base64url": string;
  };
  "recovery_policy_approval"?: {
    "core": {
      "approval_id": string;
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
    "public_key": {
      "kty": "OKP";
      "algorithm": "Ed25519";
      "key": string;
    };
    "runtime_attestation"?: {
      "kind": "self_asserted";
      "software"?: string;
      "version"?: string;
      "attestation_ref"?: string;
      "recipient_hpke_key_base64url"?: string;
    };
    "proof_of_possession": {
      "signature_algorithm": "Ed25519";
      "expires_at": string;
      "created_at": string;
      "signature": string;
    };
  };
};

/** `current-state.schema.json#/$defs/mls_group_value` — closed object schema. */
export type MlsGroupValue = {
  "effective_scope": {
    "kind": "realm";
    "realm_id": string;
  } | {
    "kind": "sidecar";
    "sidecar_id": string;
  } | {
    "kind": "realm_genesis";
  } | {
    "kind": "realm_control";
    "realm_id": string;
  } | {
    "kind": "sidecar_genesis";
  } | {
    "kind": "call";
    "parent_scope": {
      "kind": "realm";
      "realm_id": string;
    } | {
      "kind": "sidecar";
      "sidecar_id": string;
    };
    "call_id": string;
  };
  "genesis_event_ref": string;
  "cipher_suite": string;
  "current_mls_commit_event_ref": string;
  "epoch": string;
  "current_key_access_revision": string;
  "covered_key_access_revision": string;
  "public_tree_ref": string;
};
