import { expect, type APIRequestContext, type APIResponse } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { sha256CanonicalJson, authHeaders, canonicalJson, wireErrCode } from "../../helpers/coland-api";
import type { AppletInstallResponseBody } from "../../helpers/generated/spec-wire-objects";
import { type SignedPackage, type AppletRegistration, botActorId, type GhostInstallAuthority, publishAppletServiceIdDocument, installRegistrationFromResponse } from "./applet-bridge-material";
import { provisionAppletBot } from "./applet-bridge-provision";
import { prepareAppletInstallAuthoringBasis } from "./applet-bridge-basis";


export async function installApplet(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  idempotencyKey: string,
  options: {
    commitDelayMs?: number;
    exerciseAuthoringKats?: boolean;
    delegateBotMessages?: boolean;
  } = {},
): Promise<AppletRegistration> {
  const result = await rawInstallApplet(
    request,
    token,
    signed,
    realmId,
    idempotencyKey,
    undefined,
    options,
  );
  const response = result.response;
  const responseText = await response.text();
  expect(response.status(), responseText).toBe(200);
  const installed = JSON.parse(responseText) as AppletInstallResponseBody;
  expect(installed).not.toHaveProperty("bot_actor_id");
  const bot = await provisionAppletBot(request,token,signed,realmId,idempotencyKey,options);
  // The registration is local fixture bookkeeping, not a provision wire DTO.
  // Preserve the actual response identity check before using the typed candidate.
  expect(bot.bot_actor_id).toEqual(botActorId(signed,realmId));
  return installRegistrationFromResponse(
    signed,
    realmId,
    installed,
    botActorId(signed,realmId),
    result.grantActionsById,
  );
}

export type PreparedAppletInstall = {
  commitBody: Record<string, unknown>;
  grantActionsById: Map<string, string[]>;
};

export type RawAppletInstallResult = {
  response: APIResponse;
  prepared?: PreparedAppletInstall;
  grantActionsById: Map<string, string[]>;
};

export async function rawInstallApplet(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  idempotencyKey: string,
  prepared?: PreparedAppletInstall,
  options: {
    checkPlanMismatch?: boolean;
    commitDelayMs?: number;
    exerciseAuthoringKats?: boolean;
    ghostAuthority?: GhostInstallAuthority;
    delegateBotMessages?: boolean;
  } = {},
): Promise<RawAppletInstallResult> {
  await publishAppletServiceIdDocument(request, signed);
  let resolved = prepared;
  if (!resolved) {
    const effectiveScope = { kind: "realm" as const, realm_id: realmId };
    const authoring = await prepareAppletInstallAuthoringBasis(
      request,
      token,
      signed,
      realmId,
      effectiveScope,
      undefined,
      options.ghostAuthority,
      options.delegateBotMessages,
    );
    const previewUrl = `${colandBaseUrl()}/_arkret/self/applets/install/preview`;
    const preview = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(token, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        install_intent: authoring.intent,
      }),
    });
    if (!preview.ok()) {
      return {
        response: preview,
        grantActionsById: new Map(),
      };
    }
    const previewOutcome = (await preview.json()) as Record<string, unknown>;
    expect(previewOutcome).not.toHaveProperty("authoring_request");
    const plan = previewOutcome.plan as Record<string, unknown>;
    if (!plan || "plan_digest" in plan || "plan_id" in plan) throw new Error("Expected a closed install plan");
    resolved = {
      commitBody: {
        applet_package: signed.applet_package,
        authoring_request_basis: authoring.sign(),
        plan_digest: `sha256:${sha256CanonicalJson(plan)}`,
      },
      grantActionsById: authoring.grantActionsById,
    };
    expect(Object.keys(resolved.commitBody).sort()).toEqual([
      "applet_package",
      "authoring_request_basis",
      "plan_digest",
    ]);
  }
  const installUrl = `${colandBaseUrl()}/_arkret/self/applets/install`;
  if (options.exerciseAuthoringKats !== false) {
    const obsolete = { ...structuredClone(resolved.commitBody), managed_actor_bundle: {} };
    const rejected = await request.fetch(installUrl, { method: "POST", headers: {...authHeaders(token,"POST",installUrl),"content-type":"application/json","Idempotency-Key":`${idempotencyKey}-obsolete-bundle`},data:canonicalJson(obsolete)});
    expect(rejected.status()).toBe(422);
    expect(wireErrCode(await rejected.json())).toBe("schema_violation");
  }
  if (options.checkPlanMismatch) {
    // Keep the registration CAS current so the Station can actually recompute
    // the plan. This negative probe must leave the real install admissible.
    const digest = String(resolved.commitBody.plan_digest);
    const invalid = digest.slice(0, -1) + (digest.endsWith("0") ? "1" : "0");
    const mismatch = await request.post(installUrl, {
      headers: {
        ...authHeaders(token, "POST", installUrl),
        "content-type": "application/json",
        "Idempotency-Key": `${idempotencyKey}-plan-mismatch`,
      },
      data: canonicalJson({ ...resolved.commitBody, plan_digest: invalid }),
    });
    expect(mismatch.status()).toBe(409);
    expect(await mismatch.json()).toMatchObject({
      type: "https://arkret.org/problems/failed_precondition",
      reason_code: "applet_install_plan_mismatch",
      recovery_class: "resync_state_and_rebase",
    });
  }
  if (options.commitDelayMs) {
    await new Promise((resolve) => setTimeout(resolve, options.commitDelayMs));
  }
  const response = await request.fetch(installUrl, {
    method: "POST",
    headers: {
      ...authHeaders(token, "POST", installUrl),
      "content-type": "application/json",
      "Idempotency-Key": idempotencyKey,
    },
    data: canonicalJson(resolved.commitBody),
  });
  return {
    response,
    prepared: resolved,
    grantActionsById: resolved.grantActionsById,
  };
}
