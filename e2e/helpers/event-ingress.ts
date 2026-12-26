// One typed decoder for everything a test observes on Event ingress.
//
// `POST /_arkret/self/events` carries an EventAdmissionSubmission or a
// registered atomic unit whose events[] contain that same wrapper, or an
// MlsCommitSubmission whose commit_event is the sole shared Event and whose
// welcomes are recipient deliveries in the same authority transaction.
// Every listener that reached into `events[0].kind` directly kept working right
// up to the moment the wire shape moved, and then reported "no request" for a
// submission the server had actually accepted.
//
// The canonical shape is the only accepted shape. Anything else raises here
// — once, in one place — instead of turning into a silently
// empty result set in whichever scenario happened to look first.

import type { EventAdmissionSubmission } from "./generated/spec-wire-objects";

// contact-and-direct-conversation.md §5.5 signs these slots as one unit.
export const directFoundingKinds = [
  "ak.realm.create", "ak.member.state", "ak.member.state", "ak.strand.create", "ak.mls.genesis",
] as const;

export type IngressEvent = Record<string, unknown> & {
  event_id?: string;
  kind?: string;
  scope_ref?: EventAdmissionSubmission["event"]["scope_ref"];
  actor_id?: unknown;
  payload?: Record<string, unknown>;
};

export type IngressSubmission = {
  event: IngressEvent;
};

export type IngressDecodeOptions = {
  /// Prefix for the thrown message, so a failure names the listener.
  context?: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function requireEventRealmId(event: IngressEvent): string {
  if (event.scope_ref?.kind !== "realm") throw new Error("Expected a Realm-scoped Event");
  return event.scope_ref.realm_id;
}

export function eventIsInRealm(event: unknown, realmId: string | undefined): boolean {
  if (!realmId || !isRecord(event)) return false;
  const scope = event.scope_ref;
  return isRecord(scope) && scope.kind === "realm" && scope.realm_id === realmId;
}

function decodeSubmission(
  candidate: unknown,
  index: number,
  options: IngressDecodeOptions,
): IngressSubmission {
  const where = `${options.context ?? "Event ingress"} events[${index}]`;
  if (!isRecord(candidate)) {
    throw new Error(`${where} is not an object`);
  }
  if (isRecord(candidate.event)) {
    return candidate as IngressSubmission;
  }
  throw new Error(
    `${where} is not an EventAdmissionSubmission: expected a nested "event", ` +
      `got keys [${Object.keys(candidate).join(", ")}]`,
  );
}

/// Decode an already-parsed single or batch initial-publication request.
export function decodeEventIngressBody(
  body: unknown,
  options: IngressDecodeOptions = {},
): IngressSubmission[] {
  if (!isRecord(body)) {
    throw new Error(`${options.context ?? "Event ingress"} body is not an object`);
  }
  if (Array.isArray(body.events)) {
    if (!["ordinary_realm_bootstrap", "direct_conversation_founding"].includes(String(body.unit_kind))) {
      throw new Error(`${options.context ?? "Event ingress"} has no registered atomic unit_kind`);
    }
    if ("idempotency_key" in body) throw new Error("Event unit contains a transport-only idempotency key");
    const submissions = body.events.map((candidate, index) =>
      decodeSubmission(candidate, index, options),
    );
    if (body.unit_kind === "direct_conversation_founding" &&
        (submissions.length !== directFoundingKinds.length ||
          directFoundingKinds.some((kind, index) => submissions[index]?.event.kind !== kind))) {
      throw new Error("Direct founding requires the five ordered Events ending in MLS genesis");
    }
    return submissions;
  }
  if (isRecord(body.event)) {
    return [decodeSubmission(body, 0, options)];
  }
  if (isRecord(body.commit_event)) {
    if (body.commit_event.kind !== "ak.mls.commit" ||
        !Array.isArray(body.welcomes) || "idempotency_key" in body) {
      throw new Error(`${options.context ?? "Event ingress"} is not an MlsCommitSubmission`);
    }
    return [{ event: body.commit_event as IngressEvent }];
  }
  throw new Error(
    `${options.context ?? "Event ingress"} body is neither a single ` +
      `EventAdmissionSubmission, MlsCommitSubmission nor a registered atomic unit`,
  );
}

/// Decode a captured request body. Non-JSON traffic is not Event ingress and
/// yields an empty batch; a JSON body with the wrong shape still raises.
export function decodeEventIngressPostData(
  postData: string | null | undefined,
  options: IngressDecodeOptions = {},
): IngressSubmission[] {
  if (!postData) return [];
  let body: unknown;
  try {
    body = JSON.parse(postData);
  } catch {
    return [];
  }
  return decodeEventIngressBody(body, options);
}

/// The signed Events of one batch, without their publication evidence.
export function ingressEvents(
  submissions: IngressSubmission[],
): IngressEvent[] {
  return submissions.map((submission) => submission.event);
}

/// Convenience for listeners that only want the signed Events of a request.
export function decodeIngressEvents(
  postData: string | null | undefined,
  options: IngressDecodeOptions = {},
): IngressEvent[] {
  return ingressEvents(decodeEventIngressPostData(postData, options));
}
