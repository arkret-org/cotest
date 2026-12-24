import { checkGrantRevision } from "../../helpers/applet-grant-revision";
import { requireGrantAction } from "../../helpers/generated/spec-wire-objects";
import { uint64Value } from "../../helpers/uint64-decimal";
import { expect, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl, colandServiceId } from "../../helpers/env";
import { canonicalEventTimestamp, canonicalTimestamp, canonicalJson, cotestWire, sdkEventDerivedIds, queryRealmEventsApi, retypeEventDerivedId, uuidV7, serviceActorId } from "../../helpers/coland-api";
import type { AppletAuthorityMaterialRequestBody, AppletAuthorityMaterialResponseBody, CapabilityGrantObject } from "../../helpers/generated/spec-wire-objects";
import { type SignedPackage, type AppletRegistration, type ManagedActorId, appletEventProof } from "./applet-bridge-material";
import { appletProducerKeyRef, deliverAppletEvents, signedAppletTransactionHeaders } from "./applet-bridge-delivery";


export function capabilityGrantRefForAction(
  registration: AppletRegistration,
  action: string,
): string {
  const grantRef = registration.capability_grants.find((grant) =>
    grant.actions.includes(requireGrantAction(action)),
  )?.grant_ref;
  expect(grantRef, `capability grant for ${action}`).toMatch(/^ak:grant:/);
  return grantRef!;
}

/// Issue one terminal child of the installed Service's action grants.
///
/// authz/capabilities.md §2.1 / §8: a Bot or Ghost acts only through an
/// explicit grant naming its own complete ActorId; the install grants name the
/// Applet Service. applet-integration.md §6 / §11 bind the grant to the exact
/// install with `authority_control` + `applet_authority`. The parent executor
/// is Service; the terminal child executor is its own complete RealmActor subject.
export async function grantManagedActorActions(request: APIRequestContext, token: string, signed: SignedPackage, realmId: string, actorId: ManagedActorId, actions: string[]): Promise<string> {
  const effectiveScope = {kind:"realm" as const, realm_id:realmId};
  const service = serviceActorId(signed.applet_package.service_id);
  const history = await queryRealmEventsApi(request,token,realmId);
  // The administrator's history identifies fixture grant IDs only. The Service
  // obtains accepted source material through its own signed dependency read.
  const parentIds = [...new Set(actions.map(action=> {
    const parent=(history.events as Array<Record<string,unknown>>).find(event=> {
      const grant=(event.payload as {grant?:CapabilityGrantObject})?.grant;
      return event.kind==="ak.capability.grant" && grant && canonicalJson(grant.subject)===canonicalJson(service) && grant.actions.includes(requireGrantAction(action));
    });
    if(!parent) throw new Error(`Missing Service parent grant for ${action}`);
    return retypeEventDerivedId(String(parent.event_id), "grant");
  }))];
  const materialUrl = `${colandBaseUrl()}/_arkret/edge/applets/${encodeURIComponent(signed.applet_package.applet_id)}/authority-material/resolve`;
  // This live scenario exercises one real parent; multi-parent admission is guarded.
  expect(parentIds).toHaveLength(1);
  const materialRequest: AppletAuthorityMaterialRequestBody = {effective_scope:effectiveScope, grant_ids:parentIds};
  const materialResponse = await request.post(materialUrl, {
    headers: signedAppletTransactionHeaders({body:materialRequest, targetUri:materialUrl, sourceServiceId:signed.applet_package.service_id, destinationServiceId:colandServiceId(), idempotencyKey:uuidV7(), keyId:appletProducerKeyRef(signed), signingKey:signed.service_signing_private_key}),
    data: canonicalJson(materialRequest),
  });
  expect(materialResponse.status(), await materialResponse.text()).toBe(200);
  const material = await materialResponse.json() as AppletAuthorityMaterialResponseBody;
  // SDK carrier validation includes the original producer's required Device
  // evidence. Shape/cut validation does not claim signer crypto verification.
  expect(cotestWire("validate-applet-authority-material",material)).toEqual({valid:true});
  expect(material.applet_id).toBe(signed.applet_package.applet_id);
  expect(material.effective_scope).toEqual(effectiveScope);
  expect(material.registration.event.scope_ref).toEqual(effectiveScope);
  expect(material.grant_events).toHaveLength(parentIds.length);
  expect(material.current_states).toHaveLength(parentIds.length);
  for (const current of material.current_states) {
    expect(current.status).toBe("present");
    expect(uint64Value(current.governance_generation)).toBeGreaterThanOrEqual(0n);
    expect(current.effective_stream_head.stream_ref).toEqual(effectiveScope);
    expect(current.current_state).not.toHaveProperty("source_stream_ref");
    checkGrantRevision(current.current_state.selector.kind, current.current_state.revision,
      current.effective_stream_head.stream_position);
  }
  const parents = material.grant_events.map(({event,commit})=> {
    expect(event.scope_ref).toEqual(effectiveScope);
    expect(commit.event_id).toBe(event.event_id);
    expect(parentIds).toContain(retypeEventDerivedId(event.event_id,"grant"));
    return event as Record<string,unknown>;
  });
  const expiries=parents.flatMap(parent=> ((parent.payload as {grant:CapabilityGrantObject}).grant.constraints ?? []).flatMap(c=>c.constraint_kind==="temporal" && "expires_at" in c && typeof c.expires_at==="string" ? [c.expires_at] : []));
  const createdAt=canonicalTimestamp();
  const grant: Pick<CapabilityGrantObject,"schema"|"realm_id"|"issuer_actor_id"|"subject"|"actions"|"resources"|"constraints"|"issued_at"|"issuer_authority_refs">={
    schema:"ak.schema.capability.v1",realm_id:realmId,issuer_actor_id:service,subject:actorId,actions:actions.map(requireGrantAction),resources:[effectiveScope],issued_at:createdAt,
    issuer_authority_refs:[...new Set(parents.map(event=>retypeEventDerivedId(String(event.event_id),"grant")))].map(grant_id=>({kind:"grant" as const,grant_id})),
    constraints:[
      {constraint_kind:"authority_control",effect:"allow",max_authority_depth:0,authority_regrant_allowed:false},
      {constraint_kind:"authority_control",constraint_subkind:"applet_authority",effect:"allow",applet_id:signed.applet_package.applet_id,executed_by:actorId,registration_epoch:signed.applet_package.registration_epoch},
      ...(expiries.length ? [{constraint_kind:"temporal" as const,constraint_subkind:"window" as const,effect:"allow" as const,not_before:createdAt,expires_at:expiries.sort()[0]}] : []),
    ],
  };
  const unsigned={actor_id:service,kind:"ak.capability.grant",created_at:canonicalEventTimestamp(),scope_ref:effectiveScope,applet_id:signed.applet_package.applet_id,authorization_ref:parentIds[0],payload:{grant}};
  const event={...unsigned,event_id:sdkEventDerivedIds(unsigned).event_id};
  const signedEvent={...event,producer_proof:appletEventProof(appletProducerKeyRef(signed),event,signed.service_signing_private_key)};
  const outcome=await deliverAppletEvents(request,signed,[signedEvent],uuidV7());
  expect(outcome.status,JSON.stringify(outcome.rejections??[])).toBe("accepted");
  return retypeEventDerivedId(String(event.event_id),"grant");
}
