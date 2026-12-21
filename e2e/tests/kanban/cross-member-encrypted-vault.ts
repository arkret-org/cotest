import { verifiedSnapshot } from "../../helpers/snapshot-pages";
import { snapshotBody } from "../../helpers/snapshot-url";
import { createHash } from "node:crypto";
import { readOutboundVaults, writeOutboundVaultFault } from "../../helpers/outbound-vault";
import { eventIsInRealm } from "../../helpers/event-ingress";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { expect, test, type APIRequestContext, type Page } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { canonicalJson, scanRealmStreamApi } from "../../helpers/coland-api";
import { selfPathGrantHeaders } from "../../helpers/session-grant-dpop";
import { type DpopUserSession } from "../../helpers/users";


export type E2eeStorageEvidence = {
  secureEntryKeys: string[];
  localStorageE2eeKeys: string[];
  localStoragePlaintextMatches: string[];
  indexedDbPlaintextMatches: string[];
  encryptedSecureEntryCount: number;
  wrappingKeyExtractable: boolean | null;
};

// Read only the holder's outbound vault, using its non-extractable wrapping
// key. This is a local persistence assertion, never authority evidence.
// Damage authenticated local recovery data, never wire authority evidence.
// Encryption uses the actual non-extractable holder key and replacement uses
// a readwrite transaction comparing the committed ciphertext.
export async function damageCreatorVault(page: Page, realmId: string, cut: string): Promise<Record<string, any>> {
  for (const vault of await readOutboundVaults(page, true)) {
    const state = vault.state;
    const record = state.creator_bootstrap_records?.find((value: Record<string, any>) => value.intent?.effective_scope.realm_id === realmId);
    if (!record) continue;
    if (record.state !== "ready") throw new Error("local inconsistency cut requires the real ready state");
    if (cut === "quarantine_record") record.epoch_zero.encrypted_private_state = { retained_damage: [1, 2, 3] };
    else if (cut === "quarantine_private" || cut === "quarantine_write_failure") {
      const envelope = JSON.parse(new TextDecoder().decode(Uint8Array.from(record.epoch_zero.encrypted_private_state)));
      const ciphertext = String(envelope.ciphertext_hex);
      if (!/^[0-9a-f]{34,}$/.test(ciphertext)) throw new Error("the fixture needs the original valid private AEAD envelope");
      envelope.ciphertext_hex = (ciphertext[0] === "0" ? "1" : "0") + ciphertext.slice(1);
      record.epoch_zero.encrypted_private_state = Array.from(new TextEncoder().encode(JSON.stringify(envelope)));
      if (!record.artifacts.private_state_binding.startsWith("sha256:")) throw new Error("the fixture requires its declared SHA-256 material suite");
      // Preserve the saved binding so the actual private restore detects damage.
      record.artifacts.private_state_binding = `sha256:${createHash("sha256").update(Uint8Array.from(record.epoch_zero.encrypted_private_state)).digest("hex")}`;
    } else if (cut === "quarantine_queue") {
      const queue = state.items.find((item: Record<string, any>) => item.submission.event_id === record.queued_genesis.outbound_queue_item_id);
      if (!queue) throw new Error("the creator's original queue item is missing");
      queue.submission.request.event.created_at = "2026-01-01T00:00:00.000Z";
    } else if (cut === "quarantine_index") {
      state.creator_ready_index = state.creator_ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id !== realmId);
    } else throw new Error(`unknown creator inconsistency cut ${cut}`);
    await writeOutboundVaultFault(page, vault);
    return record;
  }
  throw new Error("creator ready vault not found");
}

export async function readCreatorIntents(page: Page): Promise<Record<string, any>[]> {
  return (await readCreatorRecords(page)).map((record) => record.intent);
}

// The Welcome is a recipient delivery, not a shared Event. Wait for the
// accepted member-add Commit before the recipient reload/decrypt assertions.
export async function waitForMlsCommit(
  request: APIRequestContext,
  realmId: string,
  recipientId: string,
  currentGrant: () => Promise<string>,
  minimumEpoch = 1,
  afterPosition?: number,
): Promise<void> {
  await expect
    .poll(async () => {
      for (;;) {
        const page = await scanRealmStreamApi(request, await currentGrant(), realmId, {
          limit: 500, afterPosition, waitForJoinedCut: true,
        });
        if (page.events.some(event => event.kind === "ak.mls.commit"
            && Number((event.payload as { next_epoch?: number })?.next_epoch) >= minimumEpoch)) return true;
        const end = page.commits.at(-1);
        if (!end) return false;
        const next = Number(end.stream_position);
        expect(next).toBeGreaterThan(afterPosition ?? -1);
        afterPosition = next;
        if (!page.truncated) return false;
      }
    },
      {
        timeout: 120_000,
        intervals: [1_000, 2_000, 5_000],
        message: `MLS member-add Commit for ${recipientId} was not accepted in ${realmId}`,
      },
    )
    .toBe(true);
}

// Inspect only the raw persistence representation. This deliberately does not
// decrypt the secure entry: the acceptance boundary is that localStorage has no
// E2EE mirror, IndexedDB contains only IV+ciphertext records, and its wrapping
// CryptoKey remains non-extractable.
export async function readE2eeStorageEvidence(
  page: Page,
  plaintextMarkers: string[],
): Promise<E2eeStorageEvidence> {
  return page.evaluate(async (markers) => {
    const prefix = "inkson.e2ee_plaintext_cache.v1.";
    const localStorageKeys: string[] = [];
    const localStorageValues: string[] = [];
    for (let index = 0; index < window.localStorage.length; index += 1) {
      const key = window.localStorage.key(index);
      if (!key) continue;
      localStorageKeys.push(key);
      localStorageValues.push(window.localStorage.getItem(key) ?? "");
    }

    const requestResult = (request: IDBRequest): Promise<unknown> =>
      new Promise((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () =>
          reject(request.error ?? new Error("IndexedDB request failed"));
      });
    const openRequest = window.indexedDB.open("inkson.secret.inkson", 1);
    const db = (await requestResult(openRequest)) as IDBDatabase;
    try {
      const entriesTx = db.transaction("entries", "readonly");
      const entries = entriesTx.objectStore("entries");
      const [keysResult, valuesResult] = await Promise.all([
        requestResult(entries.getAllKeys()),
        requestResult(entries.getAll()),
      ]);
      const keys = (keysResult as IDBValidKey[]).map(String);
      const values = valuesResult as Array<{ iv?: unknown; ct?: unknown }>;
      const secureEntryIndexes = keys
        .map((key, index) => (key.startsWith(prefix) ? index : -1))
        .filter((index) => index >= 0);
      const toBytes = (value: unknown): Uint8Array => {
        if (value instanceof Uint8Array) return value;
        if (value instanceof ArrayBuffer) return new Uint8Array(value);
        return new Uint8Array();
      };
      const rawIndexedDbText = values
        .flatMap((value) => [toBytes(value.iv), toBytes(value.ct)])
        .map((bytes) => new TextDecoder().decode(bytes))
        .join("\n");
      const encryptedSecureEntryCount = secureEntryIndexes.filter((index) => {
        const value = values[index];
        return (
          toBytes(value?.iv).byteLength === 12 &&
          toBytes(value?.ct).byteLength > 16
        );
      }).length;

      const wrappingTx = db.transaction("wrapping_keys", "readonly");
      const wrappingKey = (await requestResult(
        wrappingTx.objectStore("wrapping_keys").get("primary"),
      )) as CryptoKey | undefined;

      return {
        secureEntryKeys: secureEntryIndexes.map((index) => keys[index]),
        localStorageE2eeKeys: localStorageKeys.filter((key) =>
          key.includes(prefix),
        ),
        localStoragePlaintextMatches: markers.filter((marker) =>
          localStorageValues.some((value) => value.includes(marker)),
        ),
        indexedDbPlaintextMatches: markers.filter((marker) =>
          rawIndexedDbText.includes(marker),
        ),
        encryptedSecureEntryCount,
        wrappingKeyExtractable:
          typeof wrappingKey?.extractable === "boolean"
            ? wrappingKey.extractable
            : null,
      };
    } finally {
      db.close();
    }
  }, plaintextMarkers);
}

export async function assertE2eeStorageIsHardened(
  page: Page,
  plaintextMarkers: string[],
): Promise<void> {
  await expect
    .poll(() => readE2eeStorageEvidence(page, plaintextMarkers), {
      timeout: 30_000,
      intervals: [250, 500, 1_000],
      message: "account-scoped E2EE secure cache never reached IndexedDB",
    })
    .toMatchObject({
      localStorageE2eeKeys: [],
      localStoragePlaintextMatches: [],
      indexedDbPlaintextMatches: [],
      wrappingKeyExtractable: false,
    });

  const persisted = await readE2eeStorageEvidence(page, plaintextMarkers);
  expect(persisted.secureEntryKeys).toHaveLength(1);
  expect(persisted.encryptedSecureEntryCount).toBe(1);
}

export type CreatorRecoveryProof = {
  request: APIRequestContext;
  session: DpopUserSession;
  originalIntent: Record<string, any>;
  submittedCreateIds: ReadonlySet<string>;
  submittedGenesisIds: ReadonlySet<string>;
};

// Re-entering Kanban must finish the same durable creator recovery, not a new
// attempt. Return only safe progress coordinates from the polling oracle.
export async function waitForOriginalCreatorReady(
  page: Page,
  realmId: string,
  proof: CreatorRecoveryProof,
  remaining: () => number,
): Promise<void> {
  await expect.poll(async () => {
    const records = (await readCreatorRecords(page)).filter(record =>
      record.intent.effective_scope.kind === "realm" && record.intent.effective_scope.realm_id === realmId);
    expect(records.length, "one original creator record for the recovered Realm").toBe(1);
    const record = records[0];
    expect(canonicalJson(record.intent) === canonicalJson(proof.originalIntent),
      "recovery must retain the complete original intent").toBe(true);
    expect(proof.submittedCreateIds.size, "recovery must retain one original create identity").toBe(1);
    expect(proof.submittedCreateIds.has(record.intent.scope_create_event_id)).toBe(true);
    expect(["rejected", "superseded", "quarantined"].includes(record.state),
      "successful response-loss recovery must not become terminal").toBe(false);
    if (record.state !== "ready") return `creator:${String(record.state)}`;
    const accepted = record.accepted_genesis;
    const queued = record.queued_genesis;
    const receipt = record.ready_receipt;
    expect(Boolean(accepted && queued && receipt && record.governance_evidence && record.artifacts),
      "ready must carry the complete committed recovery unit").toBe(true);
    const genesis = accepted.accepted.event;
    expect(genesis.kind).toBe("ak.mls.genesis");
    expect(genesis.scope_ref).toEqual({ kind: "realm", realm_id: realmId });
    expect(canonicalJson(genesis) === canonicalJson(queued.signed_genesis.event)).toBe(true);
    expect(canonicalJson(accepted.canonical_accepted_bytes) === canonicalJson(queued.canonical_signed_bytes)).toBe(true);
    expect(accepted.accepted_bytes_digest === queued.canonical_bytes_digest).toBe(true);
    expect(proof.submittedGenesisIds.size, "one original Genesis must reach authority submission").toBe(1);
    expect(proof.submittedGenesisIds.has(genesis.event_id)).toBe(true);
    expect(receipt.accepted_genesis_event_id === genesis.event_id).toBe(true);
    expect(receipt.accepted_genesis_digest === accepted.accepted_bytes_digest).toBe(true);
    expect(canonicalJson(receipt.immutable_genesis_binding) === canonicalJson(record.governance_evidence.governance_binding)).toBe(true);
    expect(receipt.accepted_artifact_ref === genesis.event_id).toBe(true);
    expect(record.artifacts.accepted_artifact_ref === genesis.event_id).toBe(true);
    expect(receipt.ready_commit_position > 0 && receipt.ready_commit_position <= record.vault_commit_position).toBe(true);
    const readyIndex = record.ready_index.filter((entry: Record<string, any>) => entry.effective_scope.realm_id === realmId);
    expect(readyIndex.length).toBe(1);
    expect(canonicalJson(readyIndex[0]) === canonicalJson(receipt)).toBe(true);
    const winners = record.queue_items.filter((item: Record<string, any>) =>
      item.submission.request.event?.kind === "ak.mls.genesis" && eventIsInRealm(item.submission.request.event, realmId));
    expect(winners.length, "one original Genesis queue winner").toBe(1);
    expect(winners[0].submission.event_id === genesis.event_id).toBe(true);
    expect(winners[0].status).toBe("committed");
    expect(canonicalJson(winners[0].submission.state.commit) === canonicalJson(accepted.accepted.commit)).toBe(true);
    expect(Boolean(winners[0].settled_at)).toBe(true);

    // Use the registered caller-visible snapshot, with each request bounded by
    // the same readiness deadline instead of a nested independent retry budget.
    const url = new URL(`${colandBaseUrl()}/_arkret/self/realm-state-snapshots/head/resolve`);
    const response = await proof.request.post(url.toString(), { data: snapshotBody(realmId),
      timeout: remaining(),
      headers: selfPathGrantHeaders({ deviceKey: proof.session.deviceKey,
        grantJwt: proof.session.grantJwt, method: "POST", url: url.toString() }),
    });
    if (response.status() === 503) {
      const problem = await response.json();
      expect(problem.type === "https://arkret.org/problems/realm_state_snapshot_unavailable",
        "only the registered incomplete snapshot is retryable").toBe(true);
      return "current:snapshot_pending";
    }
    expect(response.status(), "formal MLS current read must succeed").toBe(200);
    const snapshot = await verifiedSnapshot(proof.request, colandBaseUrl(),
      target => selfPathGrantHeaders({ deviceKey: proof.session.deviceKey,
        grantJwt: proof.session.grantJwt, method: "GET", url: target }),
      realmId, await response.json(), remaining);
    const scope = { kind: "realm", realm_id: realmId };
    const entries = snapshot.entries.filter((entry: Record<string, any>) =>
      entry.selector?.kind === "mls_group" && canonicalJson(entry.selector.scope_ref) === canonicalJson(scope));
    expect(entries.length <= 1).toBe(true);
    if (!entries.length) return "current:genesis_pending";
    const current = entries[0].value;
    expect(canonicalJson(current.effective_scope) === canonicalJson(scope)).toBe(true);
    expect(current.epoch).toBe("0");
    expect(current.genesis_event_id === genesis.event_id).toBe(true);
    expect(current.current_mls_commit_event_id === genesis.event_id).toBe(true);
    return "ready";
  }, { timeout: remaining(), intervals: [250, 500, 1_000],
    message: "original creator recovery and accepted Genesis must converge on the Kanban route" }).toBe("ready");
}
