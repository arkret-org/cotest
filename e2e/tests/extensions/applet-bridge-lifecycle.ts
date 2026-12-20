import { expect, type APIRequestContext, type APIResponse } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { authHeaders, canonicalJson, createRealmApi, prepareSignedEventBatchSubmissionsApi, signedEventEnvelope, sha256CanonicalJson } from "../../helpers/coland-api";
import type { ActorId } from "../../helpers/generated/spec-wire-objects";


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
  const plan = JSON.parse(previewText) as {
    revoke_plan: {
      registration_epoch: string;
      reason_code: string;
      capability_revocations: Array<{
        grant_id: string;
        expected_commit_id: string;
        reason_code: string;
      }>;
      membership_removals: Array<{
        member_actor_id: ActorId;
        membership: "leave" | "remove";
        reason_code: string;
      }>;
    };
  };
  expect(plan).not.toHaveProperty("revoke_plan_digest");
  const revokePlanDigest = `sha256:${sha256CanonicalJson(plan.revoke_plan)}`;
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
  const submit = async (): Promise<Record<string, unknown>> => {
    const response = await request.post(base, {
      headers: {
        ...authHeaders(token, "POST", base),
        "content-type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      data: body,
    });
    const responseText = await response.text();
    expect(response.status(), responseText).toBe(200);
    const outcome = JSON.parse(responseText) as Record<string, unknown>;
    if (outcome.status === "complete") {
      const refs = outcome.revoked_refs as Array<Record<string, unknown> | string>;
      for (const event of [...revokeEvents, ...membershipEvents]) {
        expect(refs).toEqual(expect.arrayContaining([expect.objectContaining({event_id:event.event_id})]));
      }
      expect(refs.some(ref => typeof ref === "string" && ref.startsWith("ak:"))).toBe(true);
    }
    return outcome;
  };
  const concurrentDelivery = onCommit?.();
  const outcome = await submit();
  if (!concurrentDelivery || outcome.status !== "partially_completed") return outcome;

  // A competing stream Commit can make the candidate unavailable. Resume the
  // durable saga with the exact request after the competing delivery settles.
  const rejections = outcome.rejections as Array<{ reason_code: string }>;
  expect(rejections.length).toBeGreaterThan(0);
  for (const rejection of rejections) {
    expect(rejection.reason_code).toBe("temporarily_unavailable");
  }
  await concurrentDelivery;
  const resumed = await submit();
  expect(resumed.operation_id).toBe(outcome.operation_id);
  expect(resumed.revoke_plan_digest).toBe(outcome.revoke_plan_digest);
  const previousSteps = outcome.steps as Array<Record<string, unknown>>;
  const resumedSteps = resumed.steps as Array<Record<string, unknown>>;
  expect(resumedSteps).toHaveLength(previousSteps.length);
  for (const [index, previous] of previousSteps.entries()) {
    if (previous.submitted_event_id !== undefined) {
      expect(previous).not.toHaveProperty("committed_event_ref");
      expect(resumedSteps[index].committed_event_ref).toMatchObject({
        event_id: previous.submitted_event_id,
      });
    } else if (previous.committed_event_ref !== undefined) {
      expect(resumedSteps[index].committed_event_ref).toEqual(previous.committed_event_ref);
    } else {
      expect(resumedSteps[index].effect_ref).toBe(previous.effect_ref);
    }
  }
  return resumed;
}
