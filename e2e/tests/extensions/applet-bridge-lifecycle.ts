import { expect, type APIRequestContext, type APIResponse } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { authHeaders, canonicalJson, createRealmApi, prepareSignedEventBatchSubmissionsApi, queryRealmEventsApi, signedEventEnvelope, sha256CanonicalJson } from "../../helpers/coland-api";
import type { AppletRevokePlan, AppletRevokeResponseBody } from "../../helpers/generated/spec-wire-objects";


export async function createAppletInstallRealm(
  request: APIRequestContext,
  token: string,
  data: Parameters<typeof createRealmApi>[2],
): Promise<string> {
  const realmId = await createRealmApi(request, token, data);
  return realmId;
}

export async function revokeAppletRuntime(
  request: APIRequestContext,
  token: string,
  actorId: string,
  appletId: string,
  serviceId: string,
  realmId: string,
  idempotencyKey: string,
  onCommit?: () => Promise<APIResponse>,
  confirmedPlanDigest?: string,
): Promise<Record<string, unknown>> {
  const effectiveScope = { kind: "realm" as const, realm_id: realmId };
  const reasonCode = "requested_by_admin";
  const revokeMode = "revoke_runtime_only";
  const base = `${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(appletId)}/revoke`;
  const previewUrl = `${base}/preview`;
  const preview = await request.post(previewUrl, {
    headers: {
      ...authHeaders(token, "POST", previewUrl),
      "content-type": "application/json",
    },
    data: canonicalJson({
      service_id: serviceId,
      effective_scope: effectiveScope,
      reason_code: reasonCode,
      revoke_mode: revokeMode,
    }),
  });
  const previewText = await preview.text();
  expect(preview.status(), previewText).toBe(200);
  // applet-integration.md §4b: the preview outcome carries only the canonical
  // plan; the caller computes `revoke_plan_digest = SHA-256(JCS(revoke_plan))`.
  // Every capability intent's `expected_commit_id` is copied byte-for-byte into
  // the caller-signed `CapabilityRevokePayload`, and every managed membership
  // intent gets one caller-signed `ak.member.state` removal.
  const plan = JSON.parse(previewText) as { revoke_plan: AppletRevokePlan };
  const fences = [
    {
      registration_event_id: plan.revoke_plan.registration_event_id,
      fence_scope: "runtime" as const,
    },
  ];
  expect(plan.revoke_plan.planned_fence_refs).toEqual(fences);
  expect(plan).not.toHaveProperty("revoke_plan_digest");
  const revokePlanDigest = `sha256:${sha256CanonicalJson(plan.revoke_plan)}`;
  // A concurrent business delivery may move the stream head, but must
  // never silently expand the revocation that the administrator approved.
  if (confirmedPlanDigest !== undefined) expect(revokePlanDigest).toBe(confirmedPlanDigest);
  // The Realm controller's own authority comes from the committed genesis
  // projection, so the revoke cites no authorization source.
  const revokeEvents = plan.revoke_plan.capability_revocations.map((intent) =>
    signedEventEnvelope({
      actorId,
      realmId,
      kind: "ak.capability.revoke",
      scopeRef: effectiveScope,
      payload: {
        grant_id: intent.grant_id,
        expected_commit_id: intent.expected_commit_id,
        reason: intent.reason_code,
      },
    }),
  );
  const membershipEvents = plan.revoke_plan.membership_removals.map((intent) =>
    signedEventEnvelope({
      actorId,
      realmId,
      kind: "ak.member.state",
      scopeRef: effectiveScope,
      payload: {
        member_actor_id: intent.member_actor_id,
        membership: intent.membership,
        reason: intent.reason_code,
      },
    }),
  );
  const capabilityRevokeEvents = await prepareSignedEventBatchSubmissionsApi(
    request,
    token,
    revokeEvents,
    { context: `prepare Applet capability revoke ${appletId}` },
  );
  const membershipStateEvents = await prepareSignedEventBatchSubmissionsApi(
    request,
    token,
    membershipEvents,
    { context: `prepare Applet membership removal ${appletId}` },
  );
  const body = canonicalJson({
    service_id: serviceId,
    revoke_plan_digest: revokePlanDigest,
    effective_scope: effectiveScope,
    reason_code: reasonCode,
    revoke_mode: revokeMode,
    capability_revoke_events: capabilityRevokeEvents,
    membership_state_events: membershipStateEvents,
  });
  const submit = async (race?: Promise<APIResponse>): Promise<Record<string, unknown> | null> => {
    const response = await request.post(base, {
      headers: {
        ...authHeaders(token, "POST", base),
        "content-type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      data: body,
    });
    const responseText = await response.text();
    if (race && response.status() === 409) {
      expect(JSON.parse(responseText)).toMatchObject({
        type: "https://arkret.org/problems/failed_precondition", status: 409,
      });
      const winner = await race;
      expect(winner.status(), await winner.text()).toBe(200);
      expect(await winner.json()).toMatchObject({ status: "accepted" });
      // §4b requires zero writes on stale CAS. Confirm the original plan
      // again and sign fresh originals once, without replaying the delivery.
      const history = await queryRealmEventsApi(request, token, realmId);
      const committed = new Set((history.events as Array<{ event_id: string }>).map(event => event.event_id));
      for (const event of [...revokeEvents, ...membershipEvents]) {
        expect(committed.has(event.event_id)).toBe(false);
      }
      return null;
    }
    expect(response.status(), responseText).toBe(200);
    const outcome = JSON.parse(responseText) as AppletRevokeResponseBody;
    expect(outcome.revoke_plan_digest).toBe(revokePlanDigest);
    expect(outcome).not.toHaveProperty("steps");
    expect(outcome).not.toHaveProperty("status");
    const grants = outcome.capability_revoke_commit_refs;
    const members = outcome.membership_state_commit_refs;
    expect(grants.map(ref => ref.event_id)).toEqual(revokeEvents.map(event => event.event_id));
    expect(members.map(ref => ref.event_id)).toEqual(membershipEvents.map(event => event.event_id));
    expect(outcome.applied_fence_refs).toEqual(fences);
    expect(outcome.revoked_widget_token_ids).toEqual(plan.revoke_plan.widget_token_refs);
    const refs = [...grants, ...members];
    expect(outcome.effective_stream_head).toMatchObject({ stream_ref: effectiveScope });
    const last = refs[refs.length - 1];
    if (last) {
      expect(outcome.effective_stream_head).toEqual({
        stream_ref: effectiveScope,
        stream_position: last.stream_position,
        commit_id: last.commit_id,
      });
    }
    return outcome;
  };
  const concurrentDelivery = onCommit?.();
  const outcome = await submit(concurrentDelivery);
  await concurrentDelivery;
  if (outcome === null) {
    console.info("Concurrent delivery won the Realm head CAS. Reconfirming the revoke plan.");
    return revokeAppletRuntime(request, token, actorId, appletId, serviceId, realmId,
      `${idempotencyKey}-repreview`, undefined, revokePlanDigest);
  }
  expect(await submit()).toEqual(outcome);
  return outcome;
}
