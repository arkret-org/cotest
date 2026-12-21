import { requireGrantAction } from "../../helpers/generated/spec-wire-objects";
import { sign } from "node:crypto";
import { type APIRequestContext } from "../../helpers/arkret-test";
import { colandServiceId } from "../../helpers/env";
import { accountActorId, canonicalTimestamp, discoverRealmAuthorityRootRef, currentActorIdApi, realmAuthorityRootRef, retypeEventDerivedId, signedEventEnvelope, serviceActorId } from "../../helpers/coland-api";
import type { CapabilityGrantObject } from "../../helpers/generated/spec-wire-objects";
import { type SignedPackage, type GhostInstallAuthority, compareCanonical, appletRegistrationPayload } from "./applet-bridge-material";


export async function prepareAppletInstallAuthoringBasis(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  effectiveScope: CapabilityGrantObject["resources"][number],
  mutateRegistrationManifest?: (
    manifest: Record<string, unknown>,
  ) => void,
  ghostAuthority?: GhostInstallAuthority,
  delegateBotMessages = false,
): Promise<{
  intent: Record<string, unknown>;
  sign: () => Record<string, unknown>;
  grantActionsById: Map<string, string[]>;
}> {
  const actorId = await currentActorIdApi(request, token);
  await discoverRealmAuthorityRootRef(request, token, realmId);
  const registrationPayload = appletRegistrationPayload(signed);
  const registrationManifest = registrationPayload.manifest;
  if (
    !registrationManifest ||
    typeof registrationManifest !== "object" ||
    Array.isArray(registrationManifest)
  ) {
    throw new Error("Applet registration payload has no manifest");
  }
  mutateRegistrationManifest?.(
    registrationManifest as Record<string, unknown>,
  );
  const approvedActions = Array.from(
    new Set(signed.applet_package.requested_scopes.map(requireGrantAction)),
  );
  if (approvedActions.length === 0) {
    throw new Error("Applet install plan approved no capability actions");
  }

  const createdAt = canonicalTimestamp();
  const grants: Array<{actions: string[]; constraints: CapabilityGrantObject["constraints"]; payload:Record<string,unknown>}> = [];
  const grantActionsById = new Map<string, string[]>();
  for (const action of approvedActions) {
    const botMessage = delegateBotMessages && action === "ak.message.create";
    const ghost = action === "ak.realm.ghost.create" ? ghostAuthority : undefined;
    if (action === "ak.realm.ghost.create" && !ghost) {
      throw new Error("Ghost creation requires an explicit Realm admin grant and an external namespace");
    }
    const unsignedGrant: Pick<CapabilityGrantObject,
      "schema" | "realm_id" | "issuer_actor_id" | "subject" | "actions" |
      "resources" | "constraints" | "issued_at" | "issuer_authority_refs"
    > = {
      schema: "ak.schema.capability.v1",
      realm_id: realmId,
      issuer_actor_id: accountActorId(actorId),
      subject: serviceActorId(signed.applet_package.service_id),
      actions: [action],
      resources: [effectiveScope],
      constraints: [
        {
          constraint_kind: "authority_control",
          effect: "allow",
          max_authority_depth: botMessage ? 1 : 0,
          authority_regrant_allowed: false,
          ...(botMessage ? { allowed_managed_actor_roles: ["bot" as const] } : {}),
        },
        {
          constraint_kind: "authority_control",
          constraint_subkind: "applet_authority",
          effect: "allow",
          applet_id: signed.applet_package.applet_id,
          executed_by: serviceActorId(signed.applet_package.service_id),
          registration_epoch: signed.applet_package.registration_epoch,
          ...(ghost ? { ghost_external_namespace: ghost.namespace } : {}),
        },
        {
          constraint_kind: "temporal",
          constraint_subkind: "window",
          effect: "allow",
          not_before: createdAt,
          expires_at: canonicalTimestamp(
            new Date(Date.parse(createdAt) + 24 * 60 * 60 * 1000),
          ),
        },
      ],
      issued_at: createdAt,
      issuer_authority_refs: ghostAuthority ? [{ kind: "grant", grant_id: ghostAuthority.adminGrantId }] : [
        {
          kind: "realm_root",
          realm_id: realmId,
          authority_event_id: realmAuthorityRootRef(undefined, realmId)!,
          authority_generation: "0",
        },
      ],
    };
    unsignedGrant.constraints?.sort(compareCanonical);
    grants.push({actions: [action],constraints:unsignedGrant.constraints,payload:{grant:unsignedGrant}});
  }
  grants.sort((a,b)=>compareCanonical(a.payload,b.payload));
  const common = {
    target_station_id: colandServiceId(),
    install_actor_id: accountActorId(actorId),
    applet_id: signed.applet_package.applet_id,
    service_id: signed.applet_package.service_id,
    package_digest: signed.applet_package.package_digest,
    effective_scope: effectiveScope,
    approval_request: {
      approve_actions: signed.applet_package.requested_scopes,
      ghost_actor_mode: "policy_declared",
      delegated_native_actors_allowed: false,
      e2ee_join_allowed: false,
      widget_allowed: false,
    },
    actor_policy: {
      ghost_actor_mode: "policy_declared",
    },
    e2ee_policy: { mls_join_allowed: false },
    widget_policy: { widget_allowed: false },
  };
  const intent = {
    ...common,
    schema:"ak.schema.applet_install_intent.v1",
    expected_registration_epoch:signed.applet_package.registration_epoch,
    expected_commit_id:registrationPayload.expected_commit_id,
    issued_at:createdAt,
    authority_ref:ghostAuthority ? ghostAuthority.adminGrantId.replace(/^ak:grant:/,"ak:event:") : realmAuthorityRootRef(undefined,realmId)!,
    capability_grants:grants.map(({actions,constraints})=>({actions,constraints})),
  };
  const sign=()=>{
  const registrationEvent = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.applet.registration",
    createdAt,
    scopeRef: effectiveScope,
    payload: registrationPayload as Record<string, unknown>,
  });
  const registrationEventId = registrationEvent.event_id;
  if (typeof registrationEventId !== "string") {
    throw new Error(
      "Prepared Applet registration Event has an invalid actor frontier",
    );
  }

    const capabilityGrantEvents = grants.map(({actions,payload})=>{
      const event=signedEventEnvelope({actorId,realmId,kind:"ak.capability.grant",createdAt,scopeRef:effectiveScope,payload});
      grantActionsById.set(retypeEventDerivedId(String(event.event_id),"grant"),actions);
      return event;
    });
    return {...common,schema:"ak.schema.applet_install_authoring_request_basis.v1",
      registration_event:registrationEvent,capability_grant_events:capabilityGrantEvents};
  };
  return {intent,sign,grantActionsById};
}
