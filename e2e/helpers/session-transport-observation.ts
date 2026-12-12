import type { scanRealmStreamApi } from "./coland-api";
import type { DpopUserSession } from "./users";

export function isCanonicalSessionGrant(credential: string): boolean {
  if (!/^[A-Za-z0-9_-]{43}$/.test(credential)) return false;
  const bytes = Buffer.from(credential, "base64url");
  return bytes.length === 32 && bytes.toString("base64url") === credential;
}

// Response events arrive in protocol order; asynchronous header/body reads
// must not reorder a refresh and the captured predecessor's later denial.
export function orderedResponseObservation<T extends object>(
  observe: (response: T) => Promise<void>,
  failed: () => void,
) {
  let tail = Promise.resolve();
  const jobs = new WeakMap<T, Promise<void>>();
  return {
    enqueue(response: T) {
      tail = tail.then(() => observe(response)).catch(failed);
      jobs.set(response, tail);
    },
    async observed(response: T) {
      const job = jobs.get(response);
      if (!job) throw new Error("response was not registered with the ordered observer");
      await job;
    },
    async settled() { await tail; },
  };
}

// Opaque authorizations stay inside this observer. Public hook ids choose one
// actual issuer refresh; a concurrent refresh cannot satisfy that pair's reads.
export function sessionGrantRotationObservation(account: DpopUserSession["accountId"]) {
  const pairs: Array<{
    previous: string; successor: string; predecessorAuthorization: string;
    successorAuthorization: string; deniedAt?: number; recoveredAt?: number;
    pendingSubscriptions: Set<string>;
  }> = [];
  let sequence = 0;
  function reference(issuer: unknown, id: unknown) {
    return issuer === account.station_id && typeof id === "string" && id.length > 0
      ? JSON.stringify({ issuer_id: issuer, id }) : undefined;
  }
  function hookReference(value: unknown) {
    if (typeof value !== "string") return undefined;
    try {
      const ref = JSON.parse(value);
      if (!ref || typeof ref !== "object" || Array.isArray(ref)
        || Object.keys(ref).sort().join(",") !== "id,issuer_id") return undefined;
      return reference(ref.issuer_id, ref.id);
    } catch { return undefined; }
  }
  function pair(previous: unknown, successor: unknown) {
    const before = hookReference(previous);
    const after = hookReference(successor);
    return before === undefined || after === undefined ? undefined
      : pairs.find(item => item.previous === before && item.successor === after);
  }
  return {
    refresh(predecessorAuthorization: string, body: Record<string, unknown>) {
      const holder = body.account_id as Record<string, unknown> | null | undefined;
      if (!holder || Object.keys(holder).sort().join(",") !== "principal_id,station_id"
        || holder.principal_id !== account.principal_id || holder.station_id !== account.station_id
        || body.issuer_id !== account.station_id
        || typeof body.previous_session_grant_id !== "string" || typeof body.session_grant_id !== "string"
        || body.previous_session_grant_id === body.session_grant_id
        || typeof body.session_grant !== "string" || !body.session_grant
        || !predecessorAuthorization.startsWith("DPoP ")
        || predecessorAuthorization === `DPoP ${body.session_grant}`) {
        throw new Error("issuer refresh did not bind the expected holder and distinct grant pair");
      }
      const successorAuthorization = `DPoP ${body.session_grant}`;
      const previous = reference(body.issuer_id, body.previous_session_grant_id)!;
      const successor = reference(body.issuer_id, body.session_grant_id)!;
      const existing = pair(previous, successor);
      if (existing) {
        if (existing.predecessorAuthorization !== predecessorAuthorization
          || existing.successorAuthorization !== successorAuthorization) {
          throw new Error("issuer refresh pair changed its opaque authorization binding");
        }
        return;
      }
      pairs.push({ previous, successor,
        predecessorAuthorization, successorAuthorization, pendingSubscriptions: new Set() });
    },
    viewer(status: number, authorization: string | undefined, problemCode?: string) {
      sequence += 1;
      for (const item of pairs) {
        if (status === 401 && problemCode === "unauthenticated"
          && authorization === item.predecessorAuthorization && item.deniedAt === undefined) {
          item.deniedAt = sequence;
        }
        if (status === 200 && authorization === item.successorAuthorization
          && item.deniedAt !== undefined && sequence > item.deniedAt) {
          item.recoveredAt = sequence;
        }
      }
    },
    isRetiredAuthorization(authorization: string | undefined) {
      return pairs.some(item => item.predecessorAuthorization === authorization);
    },
    subscription(status: number, cut: string, authorization: string | undefined, problemCode?: string) {
      if (status === 401 && problemCode === "unauthenticated") {
        const retired = pairs.find(item => item.predecessorAuthorization === authorization);
        if (!retired) return false;
        retired.pendingSubscriptions.add(cut);
        return true;
      }
      if (status === 200) {
        const current = pairs.find(item => item.successorAuthorization === authorization);
        current?.pendingSubscriptions.delete(cut);
      }
      return false;
    },
    pendingSubscriptionRecoveries() {
      return pairs.reduce((count, item) => count + item.pendingSubscriptions.size, 0);
    },
    matchesPredecessor(previous: unknown, successor: unknown, authorization: string | undefined) {
      const item = pair(previous, successor);
      return item !== undefined && item.predecessorAuthorization === authorization;
    },
    recovered(previous: unknown, successor: unknown) {
      const item = pair(previous, successor);
      return item?.deniedAt !== undefined && item.recoveredAt !== undefined
        && item.recoveredAt > item.deniedAt;
    },
  };
}

export function assertAcceptedRealmScanAlignment(
  realm: string,
  scan: Awaited<ReturnType<typeof scanRealmStreamApi>>,
  deriveGenesisIds: (event: Record<string, unknown>) => { event_id: string; realm_id: string },
) {
  if (scan.truncated || scan.events.length !== scan.commits.length) {
    throw new Error("accepted Realm scan is truncated or has unpaired rows");
  }
  const eventIds = new Set<unknown>();
  const commitIds = new Set<unknown>();
  for (const [position, event] of scan.events.entries()) {
    const commit = scan.commits[position];
    const stream = commit?.stream_ref as Record<string, unknown> | null | undefined;
    const scope = event?.scope_ref as Record<string, unknown> | null | undefined;
    let eventRealm = scope?.kind === "realm" ? scope.realm_id : undefined;
    if (event?.kind === "ak.realm.create") {
      // Realm genesis cannot name itself in its digest preimage. The existing
      // SDK oracle reconstructs the typed Event and derives both exact ids.
      if (position !== 0 || Object.hasOwn(event, "realm_id")
        || !scope || typeof scope !== "object"
        || Object.keys(scope).join(",") !== "kind" || scope.kind !== "realm_genesis") {
        throw new Error(`accepted Realm genesis is not exact at position ${position}`);
      }
      const derived = deriveGenesisIds(event);
      if (derived.event_id !== event.event_id || derived.realm_id !== realm) {
        throw new Error(`accepted Realm genesis identity is not exact at position ${position}`);
      }
      eventRealm = derived.realm_id;
    }
    if (!event || !commit || typeof event.event_id !== "string" || typeof commit.commit_id !== "string"
      || eventIds.has(event.event_id) || commitIds.has(commit.commit_id)
      || eventRealm !== realm
      || commit.event_ref !== event.event_id || commit.stream_position !== position
      || !stream || typeof stream !== "object"
      || Object.keys(stream).sort().join(",") !== "kind,realm_id"
      || stream.kind !== "realm" || stream.realm_id !== realm
      || commit.previous_commit_ref !== (position === 0 ? null : scan.commits[position - 1]!.commit_id)) {
      throw new Error(`accepted Realm Event/Commit pair is not exact at position ${position}`);
    }
    eventIds.add(event.event_id);
    commitIds.add(commit.commit_id);
  }
}
