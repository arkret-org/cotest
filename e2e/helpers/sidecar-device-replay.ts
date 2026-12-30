import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import type { Request } from "./arkret-test";
import type { SidecarExchangeProjection, SidecarView } from "./generated/spec-wire-objects";

export type DeviceFoldEntry = {
  projection_digest: string;
  projection: SidecarExchangeProjection;
};

// A response can already be visible while one device still lacks a later
// control event. Only the contributing Event set may be used as a read barrier.
// Never poll away a disagreement in the projection of the same Events.
export function deviceFoldPair(
  first: DeviceFoldEntry[], second: DeviceFoldEntry[], requestId: string, responseId: string,
): [DeviceFoldEntry, DeviceFoldEntry] | "request pending" | "response pending" | "different event sets" {
  const select = (entries: DeviceFoldEntry[]) => {
    const matches = entries.filter(e => e.projection.private_request_event_id === requestId);
    if (matches.length > 1) throw new Error("Duplicate device exchange for the same request");
    return matches[0];
  };
  const a = select(first), b = select(second);
  if (!a || !b) return "request pending";
  const left = a.projection.folded_checkpoint.event_set_digest;
  const right = b.projection.folded_checkpoint.event_set_digest;
  if (left !== right) return "different event sets";
  const sawResponse = (entry: DeviceFoldEntry) =>
    entry.projection.user_facing_response_event_ids.includes(responseId);
  if (sawResponse(a) !== sawResponse(b)) throw new Error("Same Events disagree on the observed reply");
  if (!sawResponse(a)) return "response pending";
  return [a, b];
}

function hash(value: Buffer | string) {
  if (!Buffer.isBuffer(value) && typeof value !== "string") {
    throw new Error("Missing Sidecar claim evidence");
  }
  return createHash("sha256").update(value).digest("hex");
}

function requireBinding(ok: unknown, field: string): asserts ok {
  if (!ok) throw new Error(`Sidecar device claim mismatch (${field})`);
}

// Never give a test reporter the transport headers, frozen command, KeyPackage
// or original receipt, including in the malformed-response case.
function decode(bytes: Buffer) {
  try { return JSON.parse(bytes.toString("utf8")); }
  catch { throw new Error("Malformed Sidecar claim exchange"); }
}

export function deviceClaimEvidence(
  request: Request, response: Buffer, view: SidecarView, requester: string, target: string,
) {
  const body = request.postDataBuffer();
  requireBinding(body, "request body");
  const original = decode(body);
  const headers = request.headers();
  const owner = view.sidecar.controller_account_id;
  const actor = { kind: "account", account_id: owner };
  const endpoint = { kind: "device", device_id: target };
  const scope = { kind: "realm", realm_id: view.sidecar.id };
  const allocation = original?.sidecar_device_allocation;
  const auth = original?.requester_authorization;
  const token = original?.claim_request_token;
  requireBinding(typeof token === "string" && token.length && headers["idempotency-key"] === token
    && headers.dpop, "idempotency and transport proof");
  requireBinding(isDeepStrictEqual(original.requester_account_id, owner)
    && isDeepStrictEqual(original.target_account_id, owner)
    && isDeepStrictEqual(original.target_device_ids, [target])
    && original.claim_kind === "realm_membership" && original.last_resort_allowed !== true
    && isDeepStrictEqual(original.intended_scope, scope)
    && original.mls_group_id === view.mls_context.mls_group_id
    && original.service_binding?.source_id === owner.station_id
    && original.service_binding?.destination_id === owner.station_id
    && !["target_actor_id", "requester_actor_id", "target_agent_account_id", "target_agent_verification_method",
      "target_agent_key_authorize_event_id", "leaf_allocation", "target_membership_commit_id",
      "target_keypackage_ref", "pair_key", "strand_id"].some(key => key in original), "local scope and branch");
  requireBinding(auth?.kind === "device" && auth.requester_device_id === requester && requester !== target
    && auth.device_authorize_event_id && auth.signature?.signature
    && allocation?.genesis_event_id === view.mls_context.genesis_event_id
    && allocation.epoch === view.mls_context.epoch && allocation.base_group_state_event_id
    && allocation.device_authorize_event_id && Number.isSafeInteger(allocation.device_generation)
    && allocation.device_generation > 0, "original signed allocation");

  const outcome = decode(response);
  const receipt = outcome?.claim_receipt;
  const digest = hash(body);
  requireBinding(Array.isArray(outcome?.claims) && outcome.claims.length === 1
    && receipt?.request_digest === `sha256:${digest}` && receipt.claim_request_token === token
    && receipt.source_id === owner.station_id && receipt.destination_id === owner.station_id
    && receipt.signature && receipt.claims_digest && !("available_count" in outcome), "Station receipt");
  const claim = outcome.claims[0];
  const proof = claim?.claim_attestation;
  requireBinding(claim?.claim_id && claim.keypackage_ref && claim.keypackage && !claim.last_resort_only
    && isDeepStrictEqual(claim.actor_id, actor) && isDeepStrictEqual(claim.endpoint, endpoint)
    && claim.authorization_event_id === allocation.device_authorize_event_id
    && proof?.signature && isDeepStrictEqual(proof.actor_id, actor) && isDeepStrictEqual(proof.endpoint, endpoint)
    && proof.claim_id === claim.claim_id && proof.keypackage_ref === claim.keypackage_ref
    && proof.request_digest === receipt.request_digest && proof.claim_request_token === token
    && proof.authorization_event_id === claim.authorization_event_id
    && proof.mls_group_id === original.mls_group_id && isDeepStrictEqual(proof.intended_scope, scope)
    && !["sidecar_device_allocation", "device_generation", "permission_commit_id",
      "leaf_allocation_digest", "target_membership_commit_id"].some(key => key in proof || key in claim || key in receipt),
  "portable attestation");
  return {
    command: digest, outcome: hash(response), transport: hash(headers.dpop),
    token: hash(token), claim: hash(claim.claim_id), packageRef: hash(claim.keypackage_ref),
    authorization: hash(claim.authorization_event_id),
  };
}

export function verifyDeviceClaimReplay(
  first: ReturnType<typeof deviceClaimEvidence>, retry: ReturnType<typeof deviceClaimEvidence>,
  consume: Request,
) {
  requireBinding(first.command === retry.command && first.outcome === retry.outcome
    && first.transport !== retry.transport, "frozen bytes and fresh DPoP");
  const body = consume.postDataBuffer();
  requireBinding(body, "consume body");
  const receipt = decode(body);
  requireBinding(receipt && hash(receipt.claim_request_token) === first.token
    && hash(receipt.claim_id) === first.claim && hash(receipt.keypackage_ref) === first.packageRef
    && hash(receipt.authorization_event_id) === first.authorization, "durable consumption");
}

// The protocol exposes no inventory count. Check the runner-owned H directly
// inside a read-only transaction. Only digests enter SQL and only counts leave.
export async function deviceAllocationCounts(
  origin: string, view: SidecarView, target: string, packageRef?: string,
) {
  const controls = process.env.COTEST_READONLY_DATABASE_CONTROLS;
  if (!controls) throw new Error("Missing managed Station database controls");
  try {
    const lease = JSON.parse(await readFile(join(controls, "server1.json"), "utf8"));
    if (new URL(lease.public_url).origin !== origin
      || lease.station_id !== view.sidecar.controller_account_id.station_id) throw new Error();
    const db = new URL(lease.database_url);
    if (packageRef && !/^[0-9a-f]{64}$/.test(packageRef)) throw new Error();
    const query = `BEGIN READ ONLY;
      SELECT count(*), count(*) FILTER (WHERE consumed_at IS NOT NULL),
             count(*) FILTER (WHERE NOT last_resort AND claimed_at IS NOT NULL
               AND encode(sha256(convert_to(keypackage_ref,'UTF8')),'hex')='${packageRef ?? ""}')
      FROM public.mls_key_packages
      WHERE encode(sha256(convert_to(claimed_by_mls_group_id,'UTF8')),'hex')='${hash(view.mls_context.mls_group_id)}'
        AND encode(sha256(convert_to(device_id,'UTF8')),'hex')='${hash(target)}';
      ROLLBACK;`;
    const { stdout } = await promisify(execFile)("psql",
      ["-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", query], {
        windowsHide: true, timeout: 30_000, env: { ...process.env, PGHOST: db.hostname,
          PGPORT: db.port || "5432", PGUSER: decodeURIComponent(db.username),
          PGPASSWORD: decodeURIComponent(db.password), PGDATABASE: decodeURIComponent(db.pathname.slice(1)) },
      });
    if (!/^\d+\|\d+\|\d+$/.test(stdout.trim())) throw new Error();
    const [allocated, consumed, matching] = stdout.trim().split("|").map(Number);
    return { allocated, consumed, matching };
  } catch {
    throw new Error("Unable to verify Sidecar allocation in the managed Station database");
  }
}

// The Add and its one Welcome are atomic. Retain digests only, including on
// a failed comparison: the signed submission and transport proofs are private.
export function deviceAddEvidence(
  request: Request, response: Buffer, view: SidecarView, target: string,
  allocation: ReturnType<typeof deviceClaimEvidence>, canonicalDigest: (value: unknown) => string,
) {
  const bytes = request.postDataBuffer();
  requireBinding(bytes, "Add body");
  const headers = request.headers();
  requireBinding(headers["idempotency-key"] && headers.dpop, "Add transport binding");
  const submission = decode(bytes);
  const event = submission?.commit_event;
  const scope = { kind: "realm", realm_id: view.sidecar.id };
  const actor = { kind: "account", account_id: view.sidecar.controller_account_id };
  const endpoint = { kind: "device", device_id: target };
  requireBinding(event?.kind === "ak.mls.commit" && event.event_id
    && isDeepStrictEqual(event.scope_ref, scope) && isDeepStrictEqual(event.actor_id, actor)
    && Array.isArray(submission.welcomes) && submission.welcomes.length === 1, "Add author and scope");
  const welcome = submission.welcomes[0];
  requireBinding(welcome?.welcome_id && welcome.commit_event_id === event.event_id
    && isDeepStrictEqual(welcome.effective_scope, scope)
    && isDeepStrictEqual(welcome.recipient_actor_id, actor)
    && isDeepStrictEqual(welcome.recipient_endpoint, endpoint)
    && hash(welcome.keypackage_claim_id) === allocation.claim
    && welcome.ciphertext_base64url && welcome.producer_proof?.signature, "Add Welcome");
  const outcome = decode(response);
  const commit = outcome?.commit;
  requireBinding((outcome?.status === "committed" || outcome?.status === "duplicate")
    && commit?.event_id === event.event_id && commit.commit_id && commit.signature
    && isDeepStrictEqual(commit.stream_ref, scope), "Add receipt");
  return {
    committed: outcome.status === "committed", command: hash(bytes),
    key: hash(headers["idempotency-key"]), transport: hash(headers.dpop),
    commit: canonicalDigest(commit), welcome: hash(welcome.welcome_id),
    digest: `sha256:${canonicalDigest(welcome)}`,
  };
}

// A simultaneous second submission is not recovery from a dropped response.
// Use Playwright object identity only in memory, never in the failure report.
export function verifyDeviceAddSequence(
  attempts: Request[], dropped: Request | undefined, failed: Request, countAtFailure: number, retry: Request,
) {
  requireBinding(attempts[0] === dropped && failed === dropped, "Add retry did not lose the first request");
  requireBinding(countAtFailure === 1, `Add retry overlapped the first request (started=${countAtFailure})`);
  requireBinding(attempts.length === 2, `Add retry count (total=${attempts.length})`);
  requireBinding(retry !== failed && attempts[1] === retry, "Add retry response did not bind the second request");
}

export function verifyDeviceAddReplay(
  first: ReturnType<typeof deviceAddEvidence>, retry: ReturnType<typeof deviceAddEvidence>, consume: Request,
) {
  requireBinding(first.committed && first.command === retry.command && first.key === retry.key
    && first.transport !== retry.transport && first.commit === retry.commit, "Add exact replay and fresh DPoP");
  const body = consume.postDataBuffer();
  requireBinding(body, "Add consume body");
  const receipt = decode(body);
  requireBinding(receipt?.welcome_digest === first.digest && hash(receipt.welcome_delivery_id) === first.welcome,
    "Add consumed Welcome");
}
