import { contentHistoryProof } from "../../helpers/content-history-proof";
import { observeCardSaveAction } from "../../helpers/action-evidence";
import { clickCardSave } from "../../helpers/card-save";
import { boardSwitcher, prepareBoardTitle, openNewBoard, addBoardList, fillCardNarrative, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import { restartRunnerStation } from "../../helpers/station-runtime";
import { proveKanbanHistoryTail, seedKanbanHistory } from "../../helpers/kanban-history";
import { observeRequestCost } from "../../helpers/request-cost";
import { acceptPrivateRealmInvitation } from "../../helpers/private-realm-invitation";
import { waitForDurableCurrentCut } from "../../helpers/durable-current-cut";
import type { CommitStreamHead } from "../../helpers/generated/spec-wire-objects";
import { decodeIngressEvents } from "../../helpers/event-ingress";
import { installSubscriptionCut, isHttpSubscriptionPath } from "../../helpers/subscription-cut";
import os from "node:os";
import { readFileSync } from "node:fs";
import path from "node:path";
import { rm, writeFile } from "node:fs/promises";
import { installCardPlacementFault } from "../../helpers/card-placement-fault";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
// Cross-member encrypted kanban
// Contract: e2e/scenarios/kanban/cross-member-encrypted.md
// Spec refs:
//   - crypto-media/encryption-and-audit.md §2.2-§2.4 (Welcome/Commit, envelope, sync)
//   - models/realm-and-space.md §2.2 accepted MLS Genesis and since-join history
//   - models/strand-and-message.md §2-§3 (Strand private `body` content path)
//
// WHY THIS EXISTS
// ---------------
// The suite already proves two adjacent things, but NOT the one that breaks most
// in real usage:
//   - kanban/end-to-end.spec.ts: a member encrypts card content on the SAME
//     device that created the Realm (creator-device round-trip only).
//   - encryption/mls-group.spec.ts "joined member decrypts E2EE timeline
//     messages": a DIFFERENT member decrypts, but only for CHAT messages.
//   - encryption/mls-group.spec.ts "fresh device ... refuses": a second device
//     of the SAME account, and it asserts a REFUSAL, not a successful decrypt.
//
// The untested gap — and the single most-recurring real-world failure — is a
// DIFFERENT member opening another member's ENCRYPTED KANBAN CARD and actually
// DECRYPTING its private content. Every historically-recurring bug in this area
// lives here: "invitee sees 0 cards", "the other member's board flashes then
// disappears", "card stuck Restoring", "body locked / can't decrypt",
// pre-join history, accepted MLS epoch drift. This test is the missing main chain.
//
// FALSE-GREEN PROOFS (this test is written to be un-cheatable)
//   1. Card title and DESCRIPTION use distinct encrypted metadata/body carriers.
//      Seeing the title does not prove private body decryption: bob must read
//      the private DESCRIPTION body, and
//      `card-detail-body-locked` must NOT be present.
//   2. `kanban-card-redacted` (the withdrawn-content placeholder) must be absent
//      for the target card — a card that failed to decrypt/hydrate must not pass.
//   3. The description must NOT appear verbatim on alice's submit wire (proves the
//      realm was actually encrypted, not a false-green on a plaintext realm).
//   4. After bob RELOADS, the card and its decrypted body must still be present —
//      catching the "flash then live-refresh clobbers the backfill" regression.

import {
  expect,
  test,
  type APIRequestContext,
  type Page,
} from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { accountActorId, assertAuthoritySubmitOutcome, authHeaders, canonicalJson, grantCapabilityEventApi, queryRealmEventsApi, readCommitStreamHeadApi, replaceAccountDataApi, retypeEventDerivedId, scanRealmStreamApi, sdkEventDerivedObjectId, signedEventEnvelope, submitSignedEventApi, wireErrCode } from "../../helpers/coland-api";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { stepShot } from "../../helpers/screenshots";
import { selfPathGrantHeaders } from "../../helpers/session-grant-dpop";
import { activateRealmMlsApi, readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";
import { installMlsOutboundFault } from "../../helpers/mls-outbound-fault";
import { selectProductOptionByKey } from "../../helpers/product-select";
import {
  assertJointStackNotRequired,
  createDpopUserSession,
  canonicalSessionOptions,
  issueInviteLocatorToken,
  openDpopUserPageFromSession,
  openUserPage,
  type DpopUserSession,
  type JointUserPage,
} from "../../helpers/users";

// Every variant owns fresh principals and browser contexts, with no shared
// lifecycle hooks. Preserve ordinary sequential scheduling while allowing the
// remaining independent fault cuts to run after a preceding failure.
test.describe.configure({ mode: "default" });

async function selectBoard(page: Page, realm: string, board: string, title: string): Promise<void> {
  await boardSwitcher(page).click();
  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  await menu.getByRole("menuitem", { name: title, exact: true }).click();
  await expect.poll(() => decodeURIComponent(new URL(page.url()).pathname))
    .toBe(`/kanban/${realm}/board/${board}`);
  await expect(menu).toHaveCount(0);
}

type E2eeStorageEvidence = {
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
async function damageCreatorVault(page: Page, realmId: string, cut: string): Promise<Record<string, any>> {
  return page.evaluate(async ({ realmId, cut }) => {
    const result = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const db = await result(indexedDB.open("inkson.secret.inkson", 1));
    try {
      const tx = db.transaction(["entries", "wrapping_keys"], "readonly");
      const [key, names, encrypted] = await Promise.all([
        result(tx.objectStore("wrapping_keys").get("primary")) as Promise<CryptoKey>,
        result(tx.objectStore("entries").getAllKeys()), result(tx.objectStore("entries").getAll()),
      ]);
      for (let index = 0; index < names.length; index += 1) {
        const name = String(names[index]);
        if (!name.startsWith("inkson.outbound.v1::") || !name.endsWith(".standard")) continue;
        const entry = encrypted[index] as { iv: Uint8Array; ct: Uint8Array };
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Uint8Array.from(entry.iv).buffer }, key, Uint8Array.from(entry.ct).buffer);
        const state = JSON.parse(new TextDecoder().decode(plain));
        const record = state.creator_bootstrap_records?.find((record: Record<string, any>) => record.intent.effective_scope.realm_id === realmId);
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
          const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(record.epoch_zero.encrypted_private_state)));
          // Keep the saved byte binding coherent so only the actual original
          // private restore can detect this cut, not the SDK shape validator.
          record.artifacts.private_state_binding = `sha256:${Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("")}`;
        }
        else if (cut === "quarantine_queue") {
          const queue = state.items.find((item: Record<string, any>) => item.submission.event_id === record.queued_genesis.outbound_queue_item_id);
          queue.submission.request.event.created_at = "2026-01-01T00:00:00.000Z";
        } else if (cut === "quarantine_index") state.creator_ready_index = state.creator_ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id !== realmId);
        else throw new Error(`unknown creator inconsistency cut ${cut}`);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(state))));
        await new Promise<void>((resolve, reject) => {
          const write = db.transaction("entries", "readwrite");
          const entries = write.objectStore("entries");
          const current = entries.get(name);
          current.onsuccess = () => {
            const old = current.result as { iv: Uint8Array; ct: Uint8Array };
            if (!old || old.ct.length !== entry.ct.length || old.iv.length !== entry.iv.length
              || old.ct.some((byte, index) => byte !== entry.ct[index]) || old.iv.some((byte, index) => byte !== entry.iv[index])) { write.abort(); return; }
            entries.put({ iv, ct }, name);
          };
          write.oncomplete = () => resolve();
          write.onabort = () => reject(write.error ?? new Error("creator vault changed during the local fault cut"));
          write.onerror = () => reject(write.error);
        });
        return record;
      }
      throw new Error("creator ready vault not found");
    } finally { db.close(); }
  }, { realmId, cut });
}

async function readCreatorIntents(page: Page): Promise<Record<string, any>[]> {
  return (await readCreatorRecords(page)).map((record) => record.intent);
}

// The Welcome is a recipient delivery, not a shared Event. Wait for the
// accepted member-add Commit before the recipient reload/decrypt assertions.
async function waitForMlsCommit(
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
async function readE2eeStorageEvidence(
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

async function assertE2eeStorageIsHardened(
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

type CreatorRecoveryProof = {
  request: APIRequestContext;
  session: DpopUserSession;
  originalIntent: Record<string, any>;
  submittedCreateIds: ReadonlySet<string>;
  submittedGenesisIds: ReadonlySet<string>;
};

// Re-entering Kanban must finish the same durable creator recovery, not a new
// attempt. Return only safe progress coordinates from the polling oracle.
async function waitForOriginalCreatorReady(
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
    expect(genesis.realm_id === realmId).toBe(true);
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
      item.submission.request.event?.kind === "ak.mls.genesis" && item.submission.request.event.realm_id === realmId);
    expect(winners.length, "one original Genesis queue winner").toBe(1);
    expect(winners[0].submission.event_id === genesis.event_id).toBe(true);
    expect(winners[0].status).toBe("committed");
    expect(canonicalJson(winners[0].submission.state.commit) === canonicalJson(accepted.accepted.commit)).toBe(true);
    expect(Boolean(winners[0].settled_at)).toBe(true);

    // Use the registered caller-visible snapshot, with each request bounded by
    // the same readiness deadline instead of a nested independent retry budget.
    const url = new URL(`${colandBaseUrl()}/_arkret/self/realm-state-snapshot/head`);
    url.searchParams.set("realm_id", realmId);
    const response = await proof.request.get(url.toString(), {
      timeout: remaining(),
      headers: selfPathGrantHeaders({ deviceKey: proof.session.deviceKey,
        grantJwt: proof.session.grantJwt, method: "GET", url: url.toString() }),
    });
    if (response.status() === 503) {
      const problem = await response.json();
      expect(problem.type === "https://arkret.org/problems/realm_state_snapshot_unavailable",
        "only the registered incomplete snapshot is retryable").toBe(true);
      return "current:snapshot_pending";
    }
    expect(response.status(), "formal MLS current read must succeed").toBe(200);
    const snapshot = await response.json();
    const scope = { kind: "realm", realm_id: realmId };
    const entries = (snapshot.current_state_entries ?? []).filter((entry: Record<string, any>) =>
      entry.selector?.kind === "mls_group" && canonicalJson(entry.selector.scope_ref) === canonicalJson(scope));
    expect(entries.length <= 1).toBe(true);
    if (!entries.length) return "current:genesis_pending";
    const current = entries[0].value;
    expect(canonicalJson(current.effective_scope) === canonicalJson(scope)).toBe(true);
    expect(current.epoch).toBe("0");
    expect(current.genesis_event_ref === genesis.event_id).toBe(true);
    expect(current.current_mls_commit_event_ref === genesis.event_id).toBe(true);
    return "ready";
  }, { timeout: remaining(), intervals: [250, 500, 1_000],
    message: "original creator recovery and accepted Genesis must converge on the Kanban route" }).toBe("ready");
}

// Build an encrypted board + one list + one card (title only) and return the
// board's ak:space: id so the invitee can deep-link straight to it. Mirrors the
// proven flow in kanban/end-to-end.spec.ts and mls-group.spec.ts.
async function buildEncryptedBoardListCard(
  page: Page,
  realmId: string,
  boardTitle: string,
  listTitle: string,
  cardTitle: string,
  createCard = true,
  creatorRecoveryProof?: CreatorRecoveryProof,
  afterCardSubmitted?: () => Promise<Page | void>,
): Promise<string> {
  await page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
  const readinessDeadline = Date.now() + 120_000;
  const remaining = () => {
    const milliseconds = readinessDeadline - Date.now();
    expect(milliseconds > 0, "the original Kanban readiness deadline expired").toBe(true);
    return milliseconds;
  };
  await expect(page.locator(".kanban-panel")).toBeVisible({ timeout: remaining() });
  if (creatorRecoveryProof) {
    await waitForOriginalCreatorReady(page, realmId, creatorRecoveryProof, remaining);
  }
  await openNewBoard(page, { timeout: remaining() });
  await page.locator(".board-create-dialog").getByRole("textbox").fill(boardTitle, { timeout: remaining() });
  await expect(page.locator(".create-board-space-button")).toBeEnabled({ timeout: remaining() });
  const previousBoardPath = decodeURIComponent(new URL(page.url()).pathname);
  await page.locator(".create-board-space-button").click({ timeout: remaining() });
  await expect(page).toHaveURL(url => {
    const currentPath = decodeURIComponent(url.pathname);
    return currentPath !== previousBoardPath && currentPath.startsWith(`/kanban/${realmId}/board/ak:space:`);
  }, { timeout: remaining() });
  await expect(boardSwitcher(page)).toContainText(boardTitle, {
    timeout: remaining(),
  });
  await expect
    .poll(() => page.url(), { timeout: 30_000 })
    .toContain("/board/ak:space:");
  const boardId = decodeURIComponent(
    new URL(page.url()).pathname.split("/board/")[1]?.split("/")[0] ?? "",
  );
  expect(boardId, `board id from url ${page.url()}`).toMatch(/^ak:space:/);

  await addBoardList(page, listTitle);
  const column = page
    .locator(".kanban-column")
    .filter({ hasText: listTitle })
    .first();
  await expect(column).toBeVisible({ timeout: 45_000 });
  await expect(column.locator(".add-card-button")).toBeEnabled({ timeout: 120_000 });
  if (!createCard) return boardId;
  await submitBoardCardDraft(column, cardTitle);
  const resumed = await afterCardSubmitted?.();
  if (resumed) page = resumed;
  const createdCard = page.locator(".kanban-column").filter({ hasText: listTitle }).first()
    .locator(".kanban-card").filter({ hasText: cardTitle });
  await expect(createdCard).toBeVisible({ timeout: 45_000 });
  // A visible optimistic draft does not yet name an accepted Strand. Editing
  // its private tracks requires the confirmed object identity.
  await expect(createdCard).not.toHaveClass(/(?:^|\s)is-draft(?:\s|$)/, {
    timeout: 120_000,
  });
  return boardId;
}

// Add an encrypted private description to a card through the UI and assert the
// ak.strand.update was accepted AND actually encrypted (description never
// appears verbatim on the wire). Mirrors kanban/end-to-end.spec.ts.
async function addEncryptedDescription(
  page: Page,
  cardTitle: string,
  description: string,
): Promise<void> {
  await page
    .locator(".kanban-card")
    .filter({ hasText: cardTitle })
    .first()
    .click();
  await expect(page.locator(".card-detail-modal")).toBeVisible({
    timeout: 45_000,
  });
  await expect
    .poll(() => decodeURIComponent(new URL(page.url()).pathname), { timeout: 15_000 })
    .toContain("/task/ak:strand:");
  const taskId = decodeURIComponent(
    new URL(page.url()).pathname.split("/task/")[1]?.split("/")[0] ?? "",
  );
  expect(taskId, `card detail route for ${cardTitle}`).toMatch(/^ak:strand:/);
  await page.locator(".card-detail-tab-description").click();
  await page.locator(".card-detail-edit-description-button").click();

  await fillCardNarrative(page, "Description", description);
  const form = page.locator(".card-detail-edit-form");
  const save = form.locator(".card-detail-save-button");

  const responseDeadline = Date.now() + 120_000;
  let response: Awaited<ReturnType<Page["waitForResponse"]>> | undefined;
  const descriptionUpdate = (request: import("@playwright/test").Request) =>
    request.method() === "POST" && new URL(request.url()).pathname === "/_arkret/self/events"
    && decodeIngressEvents(request.postData()).some(event =>
      event.kind === "ak.strand.update" && event.payload?.strand_id === taskId);
  // Keep one observer through checkpoint recovery so an asynchronous save
  // cannot fall between short-lived response listeners.
  const strandUpdate = page.waitForResponse(
    (candidate) => descriptionUpdate(candidate.request()),
    { timeout: 120_000 },
  ).catch(() => undefined);
  let ingressObserved = false;
  let preAuthoringRetries = 0;
  let sawSaveProgress = false;
  let sawCurrentCardWait = false;
  const captureRequest = (request: import("@playwright/test").Request) => {
    if (descriptionUpdate(request)) ingressObserved = true;
  };
  page.on("request", captureRequest);
  const finishActionTrace = await observeCardSaveAction(page);
  try {
    await clickCardSave(form, Math.min(30_000, responseDeadline - Date.now()));
    while (Date.now() < responseDeadline) {
      response = await Promise.race([
        strandUpdate,
        page.waitForTimeout(Math.min(10_000, responseDeadline - Date.now())).then(() => undefined),
      ]);
      if (response) break;

      const status =
        (
          await form.locator(".card-detail-edit-status").textContent({ timeout: 1_000 }).catch(() => null)
        )?.trim() ?? "";
      if (status === "Saving...") sawSaveProgress = true;
      if (status === "Waiting for the current card before saving...") sawCurrentCardWait = true;
      if (!status || status === "Saving...") continue;
      // A checkpoint read refusal precedes Event authoring. Never retry ingress.
      const checkpointRefused = /^(?:encrypted card write is not ready: )?(?:MLS send gate is not ready: )?(?:account checkpoint changed (?:before|during) committed read|MLS checkpoint repeatedly changed during committed read)$/.test(status);
      const localGroupBehind = /^encrypted card write is not ready: MLS send gate is not ready: the local group is not at the accepted epoch [0-9]+$/.test(status);
      expect(
        checkpointRefused || localGroupBehind || status.includes("encryption_transition_pending")
          || status === "Restoring encrypted Realm state before saving..."
          || status === "Waiting for the current card before saving...",
        `description save failed before submission: ${status}`,
      ).toBe(true);
      if (!ingressObserved && Date.now() < responseDeadline
        && preAuthoringRetries < 3
        && (checkpointRefused || localGroupBehind || status.includes("encryption_transition_pending")
          || status === "Waiting for the current card before saving...")
        && await save.isEnabled()) {
        preAuthoringRetries++;
        await clickCardSave(form, Math.min(30_000, responseDeadline - Date.now()));
      }
    }
  } finally {
    page.off("request", captureRequest);
    await finishActionTrace(test.info(), { pre_authoring_retries: preAuthoringRetries,
      ingress_observed: ingressObserved, saw_save_progress: sawSaveProgress,
      saw_current_card_wait: sawCurrentCardWait }).catch(() => console.info("Card action diagnostic unavailable"));
    await test.info().attach("creator-description-pre-authoring-retries", {
      body: JSON.stringify({ pre_authoring_retries: preAuthoringRetries, ingress_observed: ingressObserved,
        saw_save_progress: sawSaveProgress, saw_current_card_wait: sawCurrentCardWait }),
      contentType: "application/json",
    });
  }
  expect(
    response,
    "description did not submit ak.strand.update within the response window",
  ).toBeDefined();

  const acceptedResponse = response!;
  const body = await acceptedResponse.text();
  expect(
    body.includes("content_encryption_floor_violation"),
    `description ak.strand.update hit the content-encryption floor — client shipped plaintext to an encrypted realm: ${acceptedResponse.status()} ${body.slice(0, 500)}`,
  ).toBe(false);
  expect(
    acceptedResponse.status(),
    `ak.strand.update should be accepted; body=${body.slice(0, 500)}`,
  ).toBeLessThan(400);
  const submitted = JSON.parse(acceptedResponse.request().postData() ?? "{}") as {
    event?: Record<string, unknown>;
  };
  expect(submitted.event?.kind).toBe("ak.strand.update");
  if (!submitted.event) {
    throw new Error("description edit did not submit an Event envelope");
  }
  expect((submitted.event.payload as Record<string, unknown>)?.strand_id).toBe(taskId);
  const outcome = JSON.parse(body) as Record<string, unknown>;
  expect(outcome.status, "a new description edit must commit").toBe("committed");
  assertAuthoritySubmitOutcome(
    outcome,
    submitted.event,
    `encrypted description edit for ${cardTitle}`,
  );
  expect(
    (acceptedResponse.request().postData() ?? "").includes(description),
    "description leaked as plaintext into the ak.strand.update wire — realm not actually encrypted",
  ).toBe(false);

  await expect(page.locator(".card-description-panel")).toContainText(
    description,
    {
      timeout: 120_000,
    },
  );
  // Close the modal so the invitee-side assertions start from the board.
  await page.locator(".card-detail-close-button").click();
}

// Open the target card as the reader and PROVE decryption: the private body is
// visible in plaintext and NO `card-detail-body-locked` affordance is shown.
async function assertCardDecrypts(
  reader: JointUserPage,
  cardTitle: string,
  expectedDescription: string,
): Promise<void> {
  const card = reader.page
    .locator(".kanban-card")
    .filter({ hasText: cardTitle })
    .first();
  await expect(
    card,
    `${reader.user.name} must see the card (cross-member projection)`,
  ).toBeVisible({
    timeout: 90_000,
  });
  // The card must be the real, hydrated card — never the withdrawn-content
  // placeholder that a decrypt/hydration failure renders.
  await expect(
    reader.page
      .locator(".board-card-redacted")
      .filter({ hasText: cardTitle }),
  ).toHaveCount(0);

  await reader.page.bringToFront();
  const detail = reader.page.getByRole("dialog", { name: cardTitle, exact: true })
    .and(reader.page.locator(".card-detail-modal"));
  const description = detail.locator(".card-description-panel");
  await expect(async () => {
    await dismissRecoveryNags(reader);
    if (!(await detail.isVisible())) {
      const restored = reader.page.locator(".card-detail-modal:visible");
      if (await restored.isVisible()) {
        await restored.locator(".card-detail-close-button").click({ timeout: 3_000 });
      }
      await card.click({ timeout: 3_000 });
    }
    // A cold projection can replace the dialog while its content mounts.
    // Observe the selected card's actual Description tab within the open step.
    await detail.locator(".card-detail-tab-description").click({ timeout: 3_000 });
    await expect(description).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 60_000, intervals: [1_000, 2_000] });

  // The decryption proof: the private body renders in plaintext...
  await expect(description).toContainText(
    expectedDescription,
    { timeout: 120_000 },
  );
  // ...and the "locked / cannot decrypt" affordance is NOT shown.
  await expect(detail.locator(".card-detail-description-locked")).toHaveCount(
    0,
  );
  await detail.locator(".card-detail-close-button").click();
}

// A member who has not set up encrypted-history recovery (every invitee, and
// any creator until they save a Recovery Key) is nagged by modal prompts — the
// "Protect your encrypted history" backup modal and the MLS recovery/unlock
// modals — whose dialog backdrop blocks board interaction and which re-appear on
// navigation. Dismiss whichever is currently up. Best-effort; never throws.
async function dismissRecoveryNags(reader: JointUserPage): Promise<void> {
  const page = reader.page;
  // The "Set up your 24-word Recovery Key" modal (required before encryption) has
  // NO dismiss affordance — it must be COMPLETED (save the generated key + confirm
  // it back). An invitee hits it the moment they touch encrypted content.
  await reader.completeRecoveryKeySetupIfPrompted(500).catch(() => undefined);
  for (const [dialogName, buttonName] of [
    ["Back up encrypted history", "Remind me later"],
    ["This device does not have the encryption key yet", "Dismiss"],
    ["Restore encryption keys", "Not now"],
  ] as const) {
    const btn = page.getByRole("dialog", { name: dialogName, exact: true })
      .getByRole("button", { name: buttonName, exact: true });
    if (await btn.isVisible({ timeout: 300 }).catch(() => false)) {
      await btn.click({ timeout: 3_000 }).catch(() => {});
    }
  }
}

// Round-trip the routed board's visibly active menu item. Decrypted titles
// are presentation, and a fresh member may only have structural current data.
// A missing board option or a different selected board still fails the exact
// route check; neither requires exposing object ids in the visible title.
async function readyReaderBoard(
  reader: JointUserPage,
  boardId: string,
  boardLabel: string,
): Promise<void> {
  const page = reader.page;
  await expect(page.locator(".kanban-panel")).toBeVisible({
    timeout: 120_000,
  });
  // Clear the recovery/backup nags whose modal backdrop blocks board interaction
  // and which re-appear on navigation.
  for (let i = 0; i < 5; i += 1) {
    await dismissRecoveryNags(reader);
    await page.waitForTimeout(400);
  }
  const trigger = boardSwitcher(page);
  await expect(async () => {
    await dismissRecoveryNags(reader);
    const detail = page.locator(".card-detail-overlay");
    if (await detail.isVisible()) {
      await detail.locator(".card-detail-close-button").click({ timeout: 3_000 });
      await expect(detail).toBeHidden({ timeout: 3_000 });
    }
    if (await trigger.getAttribute("aria-expanded") !== "true") {
      await trigger.click({ timeout: 3_000 });
    }
    const option = page.getByRole("menu").getByRole("menuitem", { name: boardLabel, exact: true });
    await expect(option).toHaveCount(1, { timeout: 3_000 });
    await option.click({ timeout: 3_000 });
    await expect(trigger).toHaveAttribute("aria-expanded", "false", { timeout: 3_000 });
  }).toPass({ timeout: 60_000, intervals: [250, 500, 1_000] });
  expect(decodeURIComponent(new URL(page.url()).pathname))
    .toMatch(new RegExp(`/board/${boardId}$`));
}

async function openReaderBoard(
  reader: JointUserPage,
  realmId: string,
  boardId: string,
  boardLabel: string,
): Promise<void> {
  await reader.page.goto(`/kanban/${realmId}/board/${boardId}`, {
    waitUntil: "domcontentloaded",
  });
  await readyReaderBoard(reader, boardId, boardLabel);
}

async function openPendingTimeline(reader: JointUserPage, realmId: string): Promise<void> {
  await reader.page.goto(`/chat/${encodeURIComponent(realmId)}`, { waitUntil: "domcontentloaded" });
  await expect(reader.page.locator(".chat-panel")).toBeVisible({ timeout: 120_000 });
  await expect(reader.page.locator(".message-list")).toBeVisible({ timeout: 120_000 });
  await expect(reader.page.locator(".chat-panel")).toHaveClass(/\binitial-sync-pending\b/);
}

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const cut of ["none", "create_response_loss", "device_evidence_unavailable", "public_blob_response_loss", "genesis_response_loss", "artifact_install_failure", "ready_publish_failure", "genesis_superseded", "genesis_rejected", "genesis_rejected_winner", "genesis_rejected_accepted", "quarantine_record", "quarantine_private", "quarantine_queue", "quarantine_index", "quarantine_write_failure"] as const) {
  const quarantineCut = cut.startsWith("quarantine_");
  const loseCreateResponse = cut === "create_response_loss";
  const loseDeviceEvidence = cut === "device_evidence_unavailable";
  const loseBlobResponse = cut === "public_blob_response_loss";
  const loseGenesisResponse = cut === "genesis_response_loss";
  const failArtifactInstall = cut === "artifact_install_failure";
  const failReadyPublish = cut === "ready_publish_failure";
  const failLocalPublication = failArtifactInstall || failReadyPublish;
  const winnerAfterRejection = cut === "genesis_rejected_winner";
  const competingGenesisWins = cut === "genesis_superseded" || winnerAfterRejection;
  const rejectedOriginalAccepted = cut === "genesis_rejected_accepted";
  const rejectGenesis = cut === "genesis_rejected" || rejectedOriginalAccepted;
  test("creator E2EE plaintext cache is encrypted in IndexedDB and survives reload" +
    (loseCreateResponse ? "; recovers accepted-create response loss before epoch zero" : "") +
    (loseDeviceEvidence ? "; Device evidence unavailable keeps acceptance before randomness" : "") +
    (loseBlobResponse ? "; restores epoch-zero unit after public blob response loss" : "") +
    (loseGenesisResponse ? "; reconciles exact accepted Genesis after response loss and unavailable query" : "") +
    (failArtifactInstall ? "; retries the whole accepted artifact install after durable write failure" : "") +
    (failReadyPublish ? "; publishes ready and its send-gate index atomically after durable write failure" : "") +
    (competingGenesisWins ? "; stops the losing queue after a distinct accepted Genesis wins" : "") +
    (rejectGenesis ? "; retains a terminal rejection and explicitly opens a new verified attempt" : "") +
    (winnerAfterRejection ? "; preserves a real Station rejection before resolving its winner" : "") +
    (rejectedOriginalAccepted ? "; quarantines a rejected original independently proved accepted" : "") +
    (quarantineCut ? `; quarantines ${cut.replace("quarantine_", "")} inconsistency without erasing recovery material` : ""), async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(240_000);

    const stamp = Date.now();
    const creatorSession = await createDpopUserSession(
      request,
      "e2ee-cache-creator",
    );
    if (!creatorSession) {
      assertJointStackNotRequired(
        "E2EE secure-cache browser acceptance requires coauth DPoP session-grant login",
      );
      test.skip(
        true,
        "coauth DPoP session-grant login is required for MLS encryption",
      );
      return;
    }

    const creator = await openUserPage(browser, creatorSession.user, {
      grantJwt: creatorSession.grantJwt,
      dpopSeedB64url: creatorSession.dpopSeedB64url,
      eventSigningSeedB64url: creatorSession.eventSigningSeedB64url,
      grantId: creatorSession.grantId,
      accountId: creatorSession.accountId,
      principalControlRealmId: creatorSession.principalControlRealmId,
      grantAudience: creatorSession.grantAudience,
      recoveryKey: creatorSession.recoveryKey,
      recoveryMaterialEvidence: creatorSession.recoveryMaterialEvidence,
    });
    const boardTitle = `Secure cache board ${stamp}`;
    const listTitle = `Secure cache list ${stamp}`;
    const cardTitle = `Secure cache card ${stamp}`;
    const privateDescription = `Secure cache private description ${stamp}`;
    const submittedCreateIds = new Set<string>();
    const submittedGenesisIds = new Set<string>();
    let frozenCreateBytes: string | undefined;
    let cutRealmId: string | undefined;
    let intentAtCut: Record<string, any> | undefined;
    let cutActive = loseCreateResponse;
    let deviceCutActive = loseDeviceEvidence;
    let deviceCutSeen = false;
    let blobCutActive = loseBlobResponse;
    let epochUnitAtCut: Record<string, any> | undefined;
    let genesisCutActive = loseGenesisResponse;
    let acceptedGenesisAtCut: Record<string, any> | undefined;
    let signedGenesisAtCut: Record<string, any> | undefined;
    let competingWinnerId: string | undefined;
    let rejectionActive = rejectGenesis;
    let closedRejection: Record<string, any> | undefined;
    await creator.page.route(/\/_arkret\/self\/streams\/scan(?:\?.*)?$/, async (route) => {
      if (genesisCutActive && acceptedGenesisAtCut) {
        const descriptor = JSON.parse(readFileSync(new URL(
          "../../../../arkret-spec/spec/v1/artifacts/registry/error-code-registry.json", import.meta.url,
        ), "utf8")).codes.find((entry: { code: string; status: string }) =>
          entry.code === "temporarily_unavailable" && entry.status === "active");
        if (!descriptor) throw new Error("missing temporarily_unavailable descriptor");
        await route.fulfill({ status: descriptor.http_status, contentType: "application/problem+json", body: JSON.stringify({
          type: descriptor.type_uri, title: descriptor.title, status: descriptor.http_status, detail: "creator exact query cut",
        }) });
        return;
      }
      await route.continue();
    });
    await creator.page.route(/\/_arkret\/self\/keys\/query(?:\?.*)?$/, async (route) => {
      if (deviceCutActive && deviceCutSeen) {
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
          device_keys: [], device_generations: [], failures: [],
        }) });
        return;
      }
      if (deviceCutActive) {
        const record = (await readCreatorRecords(creator.page)).find((value) =>
          value.state === "realm_accepted" && submittedCreateIds.has(value.intent.scope_create_event_id));
        if (record) {
          deviceCutSeen = true;
          cutRealmId = record.intent.effective_scope.realm_id;
          intentAtCut = record.intent;
          await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
            device_keys: [], device_generations: [], failures: [],
          }) });
          return;
        }
      }
      await route.continue();
    });
    await creator.page.route(/\/_arkret\/self\/blob\/upload(?:\?.*)?$/, async (route) => {
      if (blobCutActive && epochUnitAtCut) {
        await route.abort("connectionfailed");
        return;
      }
      const record = (await readCreatorRecords(creator.page)).find((value) =>
        value.epoch_zero && submittedCreateIds.has(value.intent.scope_create_event_id));
      const body = route.request().postDataBuffer();
      if (!record || !body || (!body.includes(Buffer.from(record.epoch_zero.group_info_bytes)) && !body.includes(Buffer.from(record.epoch_zero.ratchet_tree_bytes)))) {
        await route.continue();
        return;
      }
      expect(record.state, "the complete recovery unit must precede public blob observability").toMatch(/^(epoch0_state_persisted|genesis_queued|genesis_accepted|artifacts_converged|ready)$/);
      expect(record.epoch_zero.encrypted_private_state.length).toBeGreaterThan(0);
      if (blobCutActive) {
        if (!epochUnitAtCut) {
          const response = await route.fetch();
          expect(response.ok(), "the real blob store must persist material before response loss").toBe(true);
          const outcome = await response.json();
          expect([record.epoch_zero.unsigned_genesis.event.payload.group_info_ref,
            record.epoch_zero.unsigned_genesis.event.payload.ratchet_tree_ref]).toContain(outcome.blob_ref);
          epochUnitAtCut = record.epoch_zero;
          intentAtCut = record.intent;
          cutRealmId = record.intent.effective_scope.realm_id;
        }
        await route.abort("connectionfailed");
        return;
      }
      if (epochUnitAtCut) expect(record.epoch_zero).toEqual(epochUnitAtCut);
      await route.continue();
    });
    await creator.page.route(/\/_arkret\/self\/events(?:\?.*)?$/, async (route) => {
      const payload = route.request().postDataJSON() as Record<string, any>;
      const create = payload.events?.[0]?.event;
      if (payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find(
          (value) => value.intent.effective_scope.realm_id === payload.event.realm_id,
        );
        expect(record, "Genesis submission must retain its formal durable creator record").toBeDefined();
        submittedGenesisIds.add(payload.event.event_id);
        expect(record!.state).toBe("genesis_queued");
        const unsigned = { ...payload.event };
        delete unsigned.producer_proof;
        expect(record!.epoch_zero.unsigned_genesis.event).toEqual(unsigned);
        expect(record!.epoch_zero.unsigned_genesis.event.created_at).toBe(payload.event.payload.created_at);
        expect(record!.queued_genesis.signed_genesis.event).toEqual(payload.event);
        expect(record!.queued_genesis.canonical_signed_bytes).toEqual(Array.from(new TextEncoder().encode(canonicalJson(payload.event))));
        expect(record!.queued_genesis.outbound_queue_item_id).toBe(payload.event.event_id);
        expect(record!.queue_items.find((item: Record<string, any>) => item.submission.event_id === payload.event.event_id).submission.request).toEqual(payload);
        if (epochUnitAtCut) expect(record!.epoch_zero).toEqual(epochUnitAtCut);
        const pin = record!.governance_evidence;
        expect(pin.accepted_create.accepted_event).toEqual(record!.accepted_create.accepted_event);
        expect(pin.governance_binding).toEqual(record!.intent.proposed_group_genesis_binding.proposed_group_genesis_binding);
        expect(pin.canonical_proposal_bytes).toEqual(Array.from(new TextEncoder().encode(canonicalJson(record!.intent.proposed_group_genesis_binding))));
        expect(pin.creator_authority.kind).toBe("device");
        const creatorDeviceAuthority = pin.creator_authority.evidence;
        expect(creatorDeviceAuthority.account_id).toEqual(record!.intent.owner_actor_id.account_id);
        expect(creatorDeviceAuthority.device_id).toBe(record!.intent.creator_device_id);
        expect(record!.intent.creator_endpoint).toEqual({ kind: "device", device_id: creatorDeviceAuthority.device_id });
        expect(creatorDeviceAuthority.projection.authorized_generation_ref).toEqual(expect.any(Number));
        expect(creatorDeviceAuthority.projection.authorized_generation_ref).toBe(creatorDeviceAuthority.generation.current_device_generation_ref);
        expect(pin.genesis_absence.current_state_entries.some(
          (entry: Record<string, any>) => entry.selector?.kind === "mls_group" && entry.selector.scope_ref.realm_id === payload.event.realm_id,
        )).toBe(false);
        expect(record!.accepted_create.accepted_event).toEqual(record!.intent.signed_scope_create_unit.events[0].event);
        expect(record!.accepted_create.covering_commit.event_ref).toBe(record!.intent.scope_create_event_id);
        expect(record!.genesis_absence.realm_id).toBe(payload.event.realm_id);
        expect(record!.genesis_absence.visible_stream_heads.some(
          (head: Record<string, any>) => head.stream_ref.kind === "realm" && head.stream_ref.realm_id === payload.event.realm_id,
        )).toBe(true);
        expect(record!.genesis_absence.current_state_entries.some(
          (entry: Record<string, any>) => entry.selector?.kind === "mls_group" && entry.selector.scope_ref.realm_id === payload.event.realm_id,
        )).toBe(false);
      }
      if (rejectionActive && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.realm_id)!;
        cutRealmId = payload.event.realm_id;
        intentAtCut = record.intent;
        epochUnitAtCut = record.epoch_zero;
        signedGenesisAtCut = record.queued_genesis;
        // Fixture-only ordinary Event admission refusal. Production owns the
        // durable cut and obtains fresh authenticated absence on explicit retry.
        await route.fulfill({ status: 403, contentType: "application/problem+json", body: JSON.stringify({
          type: "https://arkret.org/problems/capability_denied", title: "Capability denied",
          status: 403, detail: "creator terminal rejection fixture",
        }) });
        return;
      }
      if (competingGenesisWins && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.realm_id)!;
        cutRealmId = payload.event.realm_id;
        intentAtCut = record.intent;
        epochUnitAtCut = record.epoch_zero;
        signedGenesisAtCut = record.queued_genesis;
        if (!competingWinnerId) {
          // A separate fixture client wins the real Station CAS. It never
          // installs its private material into the losing browser vault.
          competingWinnerId = await activateRealmMlsApi(request, {
            id: creatorSession.user.id, deviceId: creatorSession.user.deviceId,
            token: creatorSession.grantJwt,
          }, cutRealmId!, { stationId: creatorSession.accountId.station_id });
          expect(competingWinnerId).not.toBe(payload.event.event_id);
        }
        if (winnerAfterRejection) { await route.continue(); }
        else { await route.abort("connectionfailed"); }
        return;
      }
      if (genesisCutActive && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.realm_id.replace("ak:realm:", "ak:event:"))) {
        submittedGenesisIds.add(payload.event.event_id);
        if (!acceptedGenesisAtCut) {
          const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.realm_id)!;
          const response = await route.fetch();
          expect(response.ok()).toBe(true);
          acceptedGenesisAtCut = await response.json();
          assertAuthoritySubmitOutcome(acceptedGenesisAtCut!, payload.event, "accepted Genesis response loss");
          cutRealmId = payload.event.realm_id;
          intentAtCut = record.intent;
          epochUnitAtCut = record.epoch_zero;
          signedGenesisAtCut = record.queued_genesis;
        }
        await route.abort("connectionfailed");
        return;
      }
      if (payload.event?.kind === "ak.mls.genesis" && payload.event.realm_id === cutRealmId) {
        submittedGenesisIds.add(payload.event.event_id);
      }
      if (create?.kind === "ak.realm.create") {
        const intents = await readCreatorIntents(creator.page);
        const intent = intents.find((value) => value.scope_create_event_id === create.event_id);
        expect(intent, "the closed MLS intent must be durable before the first create request").toBeDefined();
        expect(intent!.owner_actor_id).toEqual(create.actor_id);
        expect(intent!.effective_scope).toEqual({ kind: "realm", realm_id: create.event_id.replace("ak:event:", "ak:realm:") });
        expect(intent!.creator_signer_method).toBe(create.producer_proof.verification_method);
        expect(intent!.signed_scope_create_unit).toEqual(payload);
        submittedCreateIds.add(create.event_id);
        frozenCreateBytes ??= route.request().postData()!;
        expect(route.request().postData(), "create recovery must retain the original signed request bytes").toBe(frozenCreateBytes);
        if (cutActive) {
          if (!cutRealmId) {
            const response = await route.fetch();
            expect(response.ok(), "the real authority must accept the create before response loss").toBe(true);
            const outcome = await response.json();
            expect(outcome.unit_kind).toBe("ordinary_realm_bootstrap");
            expect(outcome.status).toMatch(/^(committed|duplicate)$/);
            expect(outcome.commits).toHaveLength(payload.events.length);
            payload.events.forEach((submission: Record<string, any>, index: number) => {
              assertAuthoritySubmitOutcome({ status: outcome.status, commit: outcome.commits[index] },
                submission.event, "accepted create response loss");
            });
            intentAtCut = intent;
            cutRealmId = intent!.effective_scope.realm_id;
          }
          await route.abort("connectionfailed");
          return;
        }
      }
      await route.continue();
    });

    try {
      await creator.gotoHome();
      await creator.completeRecoveryKeySetupIfPrompted();
      await creator.acknowledgeRecommendedEncryptionPromptIfVisible();

      const createOptions = {
        title: `Secure cache realm ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join" as const,
        mlsActivated: true,
      };
      let realmId: string;
      if (failLocalPublication) {
        await creator.page.evaluate((targetState) => {
          const original = SubtleCrypto.prototype.encrypt;
          SubtleCrypto.prototype.encrypt = async function(algorithm, key, data) {
            const bytes = ArrayBuffer.isView(data)
              ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
              : new Uint8Array(data);
            let state: Record<string, any> | undefined;
            try { state = JSON.parse(new TextDecoder().decode(bytes)); } catch { /* unrelated encryption */ }
            const record = state?.creator_bootstrap_records?.find((value: Record<string, any>) => value.state === targetState);
            if (record) {
              (window as any).__creatorPublicationCut = record;
              throw new DOMException("creator durable publication cut", "OperationError");
            }
            return original.call(this, algorithm, key, data);
          };
        }, failArtifactInstall ? "artifacts_converged" : "ready");
      }
      if (loseCreateResponse || loseDeviceEvidence || loseBlobResponse || loseGenesisResponse || failLocalPublication || competingGenesisWins || rejectGenesis) {
        // Submit through the real wizard, then destroy its runtime at the
        // accepted-create response or current Device evidence boundary.
        await creator.gotoSetup();
        const wizard = creator.page.locator(".realm-lifecycle-strand").last();
        const title = wizard.locator(".realm-title-input input, .realm-title-input textarea");
        if (!(await title.isVisible().catch(() => false))) {
          await wizard.getByRole("button", { name: /^Basics/ }).first().click();
        }
        await title.fill(createOptions.title);
        await wizard.locator(".new-realm-next-button").first().click();
        await selectProductOptionByKey(wizard.locator(".realm-discoverability-input"), createOptions.discoverability);
        await selectProductOptionByKey(wizard.locator(".realm-policy-join-rule-input"), createOptions.joinRule);
        await selectProductOptionByKey(wizard.locator(".realm-policy-history-access-input"), createOptions.historyAccess);
        await selectProductOptionByKey(wizard.locator(".realm-mls-activation-input"), "after_create");
        await wizard.locator(".new-realm-next-button").first().click();
        await wizard.locator(".create-realm-button").click();
        if (failLocalPublication) {
          await expect.poll(() => creator.page.evaluate(() => (window as any).__creatorPublicationCut?.intent.effective_scope.realm_id), { timeout: 120_000 }).toBeTruthy();
          cutRealmId = await creator.page.evaluate(() => (window as any).__creatorPublicationCut.intent.effective_scope.realm_id);
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(before.state).toBe(failArtifactInstall ? "genesis_accepted" : "artifacts_converged");
          expect(before.ready_receipt).toBeUndefined();
          expect(before.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === cutRealmId)).toHaveLength(0);
          expect(before.accepted_genesis.accepted.event).toEqual(before.queued_genesis.signed_genesis.event);
          expect(Boolean(before.artifacts)).toBe(failReadyPublish);
          intentAtCut = before.intent;
          epochUnitAtCut = before.epoch_zero;
          signedGenesisAtCut = before.queued_genesis;
          acceptedGenesisAtCut = before.accepted_genesis.accepted;
          await creator.page.waitForTimeout(500);
          const still = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(still.state).toBe(before.state);
          expect(still.epoch_zero).toEqual(epochUnitAtCut);
        }
        let resumedBeforeGenesisCut = false;
        await expect.poll(async () => {
          if (!cutRealmId && !resumedBeforeGenesisCut && (loseGenesisResponse || competingGenesisWins || rejectGenesis)) {
            const openRealm = wizard.locator(".realm-setup-done").getByRole("link", { name: /Open (?:Realm|workspace)/i });
            if (await openRealm.isVisible().catch(() => false)) {
              // A real unavailable snapshot can stop setup before our target
              // cut. Re-enter its accepted Realm and resume the same record.
              resumedBeforeGenesisCut = true;
              await openRealm.click();
            }
          }
          return cutRealmId;
        }, { timeout: 120_000 }).toBeTruthy();
        if (competingGenesisWins) {
          await expect.poll(() => competingWinnerId, { timeout: 60_000 }).toBeTruthy();
          if (winnerAfterRejection) {
            await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
              { timeout: 60_000 }).toBe("rejected");
            const refused = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(refused.rejection.reason_code).toBe("mls_activation_irreversible");
            expect(refused.rejection.authority_problem.status).toBe(409);
            expect(refused.queue_items.find((item: Record<string, any>) => item.submission.event_id === refused.rejection.event_id).status).toBe("failed");
            await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
            await expect(creator.page.locator(".creator-mls-retry-button")).toBeVisible({ timeout: 60_000 });
            expect((await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!.rejection).toEqual(refused.rejection);
            let unavailableDecisions = 0;
            const captureUnavailable = async (response: import("@playwright/test").Response) => {
              if (!response.url().includes("/_arkret/self/realm-state-snapshot/head") || response.status() !== 503) return;
              const problem = await response.json().catch(() => undefined);
              if (problem?.type === "https://arkret.org/problems/realm_state_snapshot_unavailable") unavailableDecisions += 1;
            };
            creator.page.on("response", captureUnavailable);
            try {
              for (let attempt = 0; attempt < 3; attempt += 1) {
                const beforeUnavailable = unavailableDecisions;
                const retry = creator.page.locator(".creator-mls-retry-button");
                await expect(retry).toBeEnabled();
                await retry.click();
                await expect.poll(async () => {
                  const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                  if (record.state === "superseded") return true;
                  return unavailableDecisions > beforeUnavailable && await retry.isEnabled().catch(() => false)
                    && (await creator.page.locator(".creator-mls-retry").textContent())?.includes("realm_state_snapshot_unavailable");
                }, { timeout: 60_000 }).toBeTruthy();
                const afterRetry = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                if (afterRetry.state === "superseded") break;
                // A real issuance-cut change leaves the exact rejection intact.
                // A second explicit product action repeats the verified query.
                expect(afterRetry.state).toBe("rejected");
                expect(afterRetry.rejection).toEqual(refused.rejection);
                expect(afterRetry.intent).toEqual(refused.intent);
                expect(afterRetry.rejected_record).toEqual(refused.rejected_record);
                expect(afterRetry.queue_items).toEqual(refused.queue_items);
                expect(afterRetry.ready_index).toHaveLength(0);
                expect(submittedGenesisIds.size).toBe(1);
              }
            } finally { creator.page.off("response", captureUnavailable); }
          }
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state, { timeout: 60_000 }).toBe("superseded");
          const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(terminal.intent).toEqual(intentAtCut);
          expect(terminal.winner.accepted.event.event_id).toBe(competingWinnerId);
          const losingAttempt = terminal.loser_record.rejected_record ?? terminal.loser_record;
          expect(losingAttempt.epoch_zero).toEqual(epochUnitAtCut);
          expect(losingAttempt.queued_genesis).toEqual(signedGenesisAtCut);
          expect(terminal.loser_genesis).toEqual([signedGenesisAtCut!.outbound_queue_item_id, signedGenesisAtCut!.canonical_bytes_digest]);
          expect(terminal.queue_items.some((item: Record<string, any>) => item.submission.event_id === terminal.loser_genesis[0])).toBe(false);
          expect(terminal.ready_index).toHaveLength(0);
          expect(terminal.ready_receipt).toBeUndefined();
          const current = await readScopeMlsGroupCurrentApi(request, creatorSession.grantJwt, cutRealmId!);
          expect(current!.genesis_event_ref).toBe(competingWinnerId);
          expect(current!.public_tree_ref).toBe(terminal.winner.accepted.event.payload.ratchet_tree_ref);
          const historyBefore = await queryRealmEventsApi(request, creatorSession.grantJwt, cutRealmId!);
          // Space titles are encrypted metadata too. A losing private group
          // cannot author even a Board until lawful winner material is acquired.
          const assertBoardCreateBlocked = async () => {
            await expect(creator.page.locator(".kanban-panel")).toBeVisible({ timeout: 60_000 });
            await openNewBoard(creator.page);
            await creator.page.locator(".new-board-title-input :is(input,textarea)").fill(boardTitle);
            await expect(creator.page.locator(".create-board-space-button")).toBeDisabled();
          };
          await creator.page.goto(`/kanban/${cutRealmId!}`, { waitUntil: "domcontentloaded" });
          await assertBoardCreateBlocked();
          const afterNavigation = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterNavigation.state).toBe("superseded");
          expect(afterNavigation.winner).toEqual(terminal.winner);
          expect(afterNavigation.loser_record).toEqual(terminal.loser_record);
          expect(submittedGenesisIds.size).toBe(1);
          await creator.page.reload({ waitUntil: "domcontentloaded" });
          await assertBoardCreateBlocked();
          const afterReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterReload.state).toBe("superseded");
          expect(afterReload.winner).toEqual(terminal.winner);
          expect(afterReload.loser_record).toEqual(terminal.loser_record);
          expect(afterReload.queue_items.some((item: Record<string, any>) => item.submission.event_id === terminal.loser_genesis[0])).toBe(false);
          expect(afterReload.ready_index).toHaveLength(0);
          expect(submittedGenesisIds.size).toBe(1);
          expect(submittedCreateIds.size).toBe(1);
          expect(await queryRealmEventsApi(request, creatorSession.grantJwt, cutRealmId!)).toEqual(historyBefore);
          await stepShot(creator.page, testInfo, "A-superseded-loser-stays-unwritable-after-reload");
          return;
        }
        if (rejectGenesis) {
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
            { timeout: 60_000 }).toBe("rejected");
          const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          closedRejection = terminal.rejection;
          expect(terminal.intent).toEqual(intentAtCut);
          expect(terminal.rejected_record.epoch_zero).toEqual(epochUnitAtCut);
          expect(terminal.rejected_record.queued_genesis).toEqual(signedGenesisAtCut);
          expect(closedRejection!.event_id).toBe(signedGenesisAtCut!.outbound_queue_item_id);
          expect(closedRejection!.canonical_bytes_digest).toBe(signedGenesisAtCut!.canonical_bytes_digest);
          expect(closedRejection!.reason_code).toBe("capability_denied");
          expect(closedRejection!.stage).toBe("authority_submit");
          expect(closedRejection!.authority_problem.status).toBe(403);
          expect(closedRejection!.last_verified.current_snapshot.realm_id).toBe(cutRealmId);
          const stopped = terminal.queue_items.find((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id);
          expect(stopped.status).toBe("failed");
          expect(stopped.last_problem).toEqual(closedRejection!.authority_problem);
          expect(stopped.settled_at).toBeTruthy();
          expect(terminal.ready_index).toHaveLength(0);
          if (rejectedOriginalAccepted) {
            const url = `${colandBaseUrl()}/_arkret/self/events`;
            const response = await request.post(url, {
              data: canonicalJson(stopped.submission.request),
              headers: { "content-type": "application/json", ...selfPathGrantHeaders({
                deviceKey: creatorSession.deviceKey, grantJwt: creatorSession.grantJwt, method: "POST", url,
              }) },
            });
            expect(response.ok(), "the actual Station accepts the exact previously rejected original fixture").toBe(true);
            const outcome = await response.json();
            assertAuthoritySubmitOutcome(outcome, stopped.submission.request.event, "accepted original contradicting local rejection");
            rejectionActive = false;
            await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
            for (let retry = 0; retry < 3; retry += 1) {
              await expect(creator.page.locator(".creator-mls-retry-button").first()).toBeEnabled({ timeout: 60_000 });
              await creator.page.locator(".creator-mls-retry-button").first().click();
              await expect.poll(async () => {
                const current = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                if (current.state === "quarantined") return "quarantined";
                if (await creator.page.locator(".creator-mls-retry").filter({ hasText: "realm_state_snapshot_unavailable" }).count()) return "retryable_unavailable";
                return "pending";
              }, { timeout: 60_000 }).not.toBe("pending");
              const current = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
              if (current.state === "quarantined") break;
              expect(current.state).toBe("rejected");
              expect(current.rejection).toEqual(terminal.rejection);
              expect(current.rejected_record).toEqual(terminal.rejected_record);
              expect(current.queue_items).toEqual(terminal.queue_items);
            }
            const quarantined = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(quarantined.state).toBe("quarantined");
            expect(quarantined.intent).toEqual(terminal.intent);
            expect(quarantined.diagnostic.last_state).toBe("rejected");
            expect(quarantined.diagnostic.invariant).toBe("accepted_result");
            expect(quarantined.diagnostic.event_id).toBe(closedRejection!.event_id);
            expect(quarantined.diagnostic.accepted_winner.kind).toBe("winner");
            expect(quarantined.diagnostic.accepted_winner.winner.accepted.event).toEqual(stopped.submission.request.event);
            expect(quarantined.diagnostic.recovery_record.rejection).toEqual(terminal.rejection);
            expect(quarantined.diagnostic.recovery_record.rejected_record).toEqual(terminal.rejected_record);
            expect(quarantined.ready_index).toHaveLength(0);
            await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
            await expect(creator.page.locator(".creator-mls-retry-button")).toHaveCount(0);
            await creator.page.reload({ waitUntil: "domcontentloaded" });
            await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
            const reopened = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(reopened.diagnostic).toEqual(quarantined.diagnostic);
            expect(reopened.intent).toEqual(terminal.intent);
            expect(submittedGenesisIds.size).toBe(1);
            expect(submittedCreateIds.size).toBe(1);
            await stepShot(creator.page, testInfo, "A-rejected-original-accepted-conflict-stays-quarantined");
            return;
          }
          await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
          await expect(creator.page.locator(".creator-mls-retry-button")).toBeVisible({ timeout: 60_000 });
          const afterReentry = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterReentry.state).toBe("rejected");
          expect(afterReentry.rejection).toEqual(closedRejection);
          expect(submittedGenesisIds.size).toBe(1);
          let holdRetryAbsence = true;
          let retryAbsenceCuts = 0;
          let releaseRetryAbsence!: () => void;
          const retryAbsenceResponse = new Promise<void>(resolve => { releaseRetryAbsence = resolve; });
          let freshAbsenceResponses = 0;
          let freshAttemptStartedAt = Number.POSITIVE_INFINITY;
          creator.page.on("response", response => {
            const request = response.request();
            if (response.status() !== 200 || request.method() !== "POST"
              || new URL(response.url()).pathname !== "/_arkret/self/streams/scan"
              || request.timing().startTime < freshAttemptStartedAt) return;
            const query = request.postDataJSON() as Record<string, unknown>;
            if (query.realm_id === cutRealmId) freshAbsenceResponses++;
          });
          await creator.page.route(/\/_arkret\/self\/streams\/scan(?:\?.*)?$/, async (route) => {
            const query = route.request().postDataJSON() as Record<string, any>;
            if (holdRetryAbsence && query.realm_id === cutRealmId) {
              retryAbsenceCuts += 1;
              await retryAbsenceResponse;
              await route.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({
                type: "https://arkret.org/problems/temporarily_unavailable", title: "Temporarily unavailable",
                status: 503, detail: "creator new-attempt absence cut",
              }) });
            } else { await route.fallback(); }
          });
          try {
            await creator.page.locator(".creator-mls-retry-button").click();
            await expect.poll(() => retryAbsenceCuts, { timeout: 60_000 }).toBeGreaterThan(0);
            await expect(creator.page.locator(".creator-mls-retry-button")).toBeDisabled();
          } finally {
            releaseRetryAbsence();
          }
          await expect(creator.page.locator(".creator-mls-retry-button")).toBeEnabled({ timeout: 60_000 });
          const blocked = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(blocked.state).toBe("rejected");
          expect(blocked.rejection).toEqual(closedRejection);
          expect(submittedGenesisIds.size).toBe(1);
          holdRetryAbsence = false;
          freshAttemptStartedAt = Date.now();
          rejectionActive = false;
          epochUnitAtCut = undefined;
          signedGenesisAtCut = undefined;
          await creator.page.locator(".creator-mls-retry-button").click();
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
            { timeout: 90_000 }).toBe("ready");
          const retried = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(retried.intent).toEqual(intentAtCut);
          expect(retried.closed_attempts).toEqual([closedRejection]);
          expect(retried.queue_items.some((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id)).toBe(false);
          expect(retried.queued_genesis.outbound_queue_item_id).not.toBe(closedRejection!.event_id);
          const freshCut = retried.governance_evidence.accepted_create.authority_root;
          const rejectedCut = closedRejection!.last_verified.accepted_create.authority_root;
          for (const basis of [freshCut, rejectedCut]) {
            expect(basis.account_id).toEqual(creatorSession.accountId);
            expect(basis.session_grant_ref).toEqual({
              issuer_id: creatorSession.grantIssuerId,
              id: creatorSession.grantId,
            });
            expect(basis.snapshot.realm_id).toBe(cutRealmId);
            expect(Number.isSafeInteger(basis.request_sequence)).toBe(true);
            expect(basis.request_sequence).toBeGreaterThan(0);
          }
          expect(freshCut.session_epoch).toBe(rejectedCut.session_epoch);
          expect(freshCut).not.toHaveProperty("current_assertion");
          expect(freshCut.realm_genesis).toEqual(rejectedCut.realm_genesis);
          expect(Date.parse(freshCut.snapshot.created_at))
            .toBeGreaterThanOrEqual(Date.parse(rejectedCut.snapshot.created_at));
          // Re-entering the route recreates the consumer and its local counter.
          // The final ready cut is also later than the SDK's actual reopen cut.
          // Prove an independent successful absence read after this retry;
          // SDK reopen_rejected separately rejects reuse of its exact old read.
          await expect.poll(() => freshAbsenceResponses, { timeout: 30_000,
            message: "the explicit new attempt must consume a fresh successful absence query" })
            .toBeGreaterThan(0);
          expect(submittedGenesisIds.size).toBe(2);
          epochUnitAtCut = undefined;
          signedGenesisAtCut = undefined;
        }
        if (loseDeviceEvidence) {
          expect(deviceCutSeen).toBe(true);
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId);
          expect(before!.state).toBe("realm_accepted");
          expect(before!.governance_evidence).toBeUndefined();
        }
        if (loseBlobResponse) {
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId);
          expect(before!.state).toBe("epoch0_state_persisted");
          expect(before!.queued_genesis).toBeUndefined();
          expect(before!.epoch_zero).toEqual(epochUnitAtCut);
        }
        if (loseGenesisResponse) {
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(before.state).toBe("genesis_queued");
          expect(before.accepted_genesis, "HTTP acceptance cannot bypass the unavailable exact query").toBeUndefined();
          expect(before.epoch_zero).toEqual(epochUnitAtCut);
          expect(before.queued_genesis).toEqual(signedGenesisAtCut);
        } else if (!failLocalPublication && !rejectGenesis) {
          expect(submittedGenesisIds.size, "the crash cut precedes every Genesis submission").toBe(0);
        }
        realmId = cutRealmId!;
        await stepShot(creator.page, testInfo, loseGenesisResponse ? "A-genesis-response-and-query-lost" : loseBlobResponse ? "A-public-blob-response-lost" : loseDeviceEvidence ? "A-device-evidence-unavailable" : "A-accepted-create-response-lost");
        await creator.page.goto(`/chat/${encodeURIComponent(realmId)}`, { waitUntil: "domcontentloaded" });
        cutActive = false;
        deviceCutActive = false;
        blobCutActive = false;
        genesisCutActive = false;
      } else {
        realmId = await creator.createRealm(createOptions);
      }
      expect(submittedCreateIds.size).toBe(1);
      const intentBeforeReload = (await readCreatorIntents(creator.page)).find(
        (intent) => intent.effective_scope.realm_id === realmId,
      );
      expect(intentBeforeReload).toBeDefined();
      if (loseCreateResponse || loseDeviceEvidence || loseBlobResponse || loseGenesisResponse || failLocalPublication) expect(intentBeforeReload).toEqual(intentAtCut);
      const boardId = await buildEncryptedBoardListCard(
        creator.page,
        realmId,
        boardTitle,
        listTitle,
        cardTitle,
        true,
        (loseCreateResponse || loseDeviceEvidence || loseBlobResponse || loseGenesisResponse || failLocalPublication)
          ? { request, session: creatorSession, originalIntent: intentAtCut!,
          submittedCreateIds, submittedGenesisIds } : undefined,
      );
      await addEncryptedDescription(
        creator.page,
        cardTitle,
        privateDescription,
      );
      if (loseCreateResponse || loseDeviceEvidence || loseBlobResponse || loseGenesisResponse || failLocalPublication) {
        expect(submittedGenesisIds.size, "background recovery must author one Genesis for the original scope").toBe(1);
        expect(submittedCreateIds.size).toBe(1);
      }

      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      const recordBeforeReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
      const pinBeforeReload = recordBeforeReload.governance_evidence;
      if (rejectGenesis) expect(recordBeforeReload.closed_attempts).toEqual([closedRejection]);
      expect(recordBeforeReload.state).toBe("ready");
      const readyReceipt = recordBeforeReload.ready_receipt;
      expect(readyReceipt.accepted_genesis_event_id).toBe(recordBeforeReload.accepted_genesis.accepted.event.event_id);
      expect(readyReceipt.accepted_genesis_digest).toBe(recordBeforeReload.accepted_genesis.accepted_bytes_digest);
      expect(readyReceipt.immutable_genesis_binding).toEqual(recordBeforeReload.governance_evidence.governance_binding);
      expect(readyReceipt.accepted_artifact_ref).toBe(readyReceipt.accepted_genesis_event_id);
      expect(readyReceipt.ready_commit_position).toBeGreaterThan(0);
      expect(readyReceipt.ready_commit_position).toBeLessThanOrEqual(recordBeforeReload.vault_commit_position);
      expect(recordBeforeReload.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
      expect(recordBeforeReload.artifacts.accepted_artifact_ref).toBe(readyReceipt.accepted_artifact_ref);
      expect(recordBeforeReload.artifacts.consistency_checks.group_info_bytes).toEqual(recordBeforeReload.epoch_zero.group_info_bytes);
      expect(recordBeforeReload.artifacts.consistency_checks.ratchet_tree_bytes).toEqual(recordBeforeReload.epoch_zero.ratchet_tree_bytes);
      const accepted = recordBeforeReload.accepted_genesis;
      expect(accepted.accepted.event).toEqual(recordBeforeReload.queued_genesis.signed_genesis.event);
      expect(accepted.canonical_accepted_bytes).toEqual(recordBeforeReload.queued_genesis.canonical_signed_bytes);
      expect(accepted.accepted_bytes_digest).toBe(recordBeforeReload.queued_genesis.canonical_bytes_digest);
      const ledger = recordBeforeReload.queue_items.find((item: Record<string, any>) => item.submission.event_id === accepted.accepted.event.event_id);
      expect(ledger.status).toBe("committed");
      expect(ledger.submission.state.commit).toEqual(accepted.accepted.commit);
      expect(ledger.settled_at).toBeTruthy();
      if (acceptedGenesisAtCut) expect(accepted.accepted.commit).toEqual(acceptedGenesisAtCut.commit);
      if (signedGenesisAtCut) expect(recordBeforeReload.queued_genesis).toEqual(signedGenesisAtCut);
      expect(recordBeforeReload.epoch_zero).toBeDefined();
      expect(recordBeforeReload.queued_genesis).toBeDefined();
      if (epochUnitAtCut) expect(recordBeforeReload.epoch_zero).toEqual(epochUnitAtCut);
      expect(pinBeforeReload).toBeDefined();
      await stepShot(creator.page, testInfo, "A-secure-cache-before-reload");

      await creator.page.reload({ waitUntil: "domcontentloaded" });
      await readyReaderBoard(creator, boardId, boardTitle);
      expect((await readCreatorIntents(creator.page)).find(
        (intent) => intent.effective_scope.realm_id === realmId,
      )).toEqual(intentBeforeReload);
      expect(submittedCreateIds.size).toBe(1);
      expect((await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!.governance_evidence).toEqual(pinBeforeReload);
      const recordAfterReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
      expect(recordAfterReload.state).toBe("ready");
      if (rejectGenesis) {
        expect(recordAfterReload.closed_attempts).toEqual([closedRejection]);
        expect(submittedGenesisIds.size).toBe(2);
        expect(recordAfterReload.queue_items.some((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id)).toBe(false);
      }
      expect(recordAfterReload.ready_receipt).toEqual(readyReceipt);
      expect(recordAfterReload.artifacts).toEqual(recordBeforeReload.artifacts);
      expect(recordAfterReload.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
      expect(recordAfterReload.accepted_genesis).toEqual(recordBeforeReload.accepted_genesis);
      expect(recordAfterReload.epoch_zero).toEqual(recordBeforeReload.epoch_zero);
      expect(recordAfterReload.queued_genesis).toEqual(recordBeforeReload.queued_genesis);
      await assertCardDecrypts(creator, cardTitle, privateDescription);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      await stepShot(creator.page, testInfo, "B-secure-cache-after-reload");
      if (quarantineCut) {
        if (cut === "quarantine_write_failure") {
          // The mounted board can recover the record as soon as it changes.
          // Release its writers before staging the damage for the next boot.
          const idleUrl = new URL("/__cotest__/unmounted-board", creator.page.url()).href;
          await creator.page.route(idleUrl, route => route.fulfill({
            status: 200, contentType: "text/html", body: "<!doctype html><title>Board closed</title>",
          }), { times: 1 });
          await creator.page.goto(idleUrl, { waitUntil: "load" });
        }
        const damaged = await damageCreatorVault(creator.page, realmId, cut);
        const genesisCount = submittedGenesisIds.size;
        const genesisId = damaged.queued_genesis.outbound_queue_item_id;
        const boardUrl = `/kanban/${realmId}/board/${boardId}`;
        if (cut === "quarantine_write_failure") {
          await creator.page.addInitScript(() => {
            (window as any).__creatorQuarantineWriteCut = {
              installed: false,
              queryPresent: new URL(location.href).searchParams.has("creator-vault-write-cut"),
              encryptCalls: 0,
              vaultCalls: 0,
              quarantineCalls: 0,
            };
            if (!new URL(location.href).searchParams.has("creator-vault-write-cut")) return;
            (window as any).__creatorQuarantineWriteCut.installed = true;
            const original = SubtleCrypto.prototype.encrypt;
            SubtleCrypto.prototype.encrypt = async function(algorithm, key, data) {
              (window as any).__creatorQuarantineWriteCut.encryptCalls += 1;
              const bytes = ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data);
              let value: Record<string, any> | undefined;
              try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch { /* unrelated encryption */ }
              if (Array.isArray(value?.creator_bootstrap_records)) {
                (window as any).__creatorQuarantineWriteCut.vaultCalls += 1;
              }
              if (value?.creator_bootstrap_records?.some((record: Record<string, any>) => record.state === "quarantined")) {
                (window as any).__creatorQuarantineWriteCut.quarantineCalls += 1;
                (window as any).__creatorQuarantineWriteFailed = true;
                throw new DOMException("creator quarantine durable write cut", "OperationError");
              }
              return original.call(this, algorithm, key, data);
            };
          });
          await creator.page.goto(`${boardUrl}?creator-vault-write-cut=1`, { waitUntil: "domcontentloaded" });
          await expect.poll(() => creator.page.evaluate(() => Boolean((window as any).__creatorQuarantineWriteFailed)), { timeout: 60_000 }).toBe(true);
          const pending = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
          const { queue_items, ready_index, vault_commit_position, ...pendingRecord } = pending;
          expect(pendingRecord, "failed quarantine publication must retain the entire prior durable record").toEqual(damaged);
          expect(ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
          await expect(creator.page.locator(".creator-mls-quarantined")).toHaveCount(0);
        }
        await creator.page.goto(boardUrl, { waitUntil: "domcontentloaded" });
        await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)?.state, { timeout: 60_000 }).toBe("quarantined");
        const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
        expect(terminal.intent).toEqual(damaged.intent);
        expect(terminal.diagnostic.last_state).toBe("ready");
        expect(terminal.diagnostic.invariant).toBeTruthy();
        if (cut === "quarantine_private" || cut === "quarantine_write_failure") expect(terminal.diagnostic.invariant).toBe("private_material");
        expect(terminal.diagnostic.invariant_detail).toBeTruthy();
        expect(terminal.diagnostic.reason_code).toMatch(/^creator_.+_mismatch$/);
        expect(terminal.diagnostic.detected_at).toBeTruthy();
        expect(terminal.diagnostic.event_id).toBe(genesisId);
        expect(terminal.diagnostic.canonical_bytes_digest).toBe(damaged.queued_genesis.canonical_bytes_digest);
        expect(terminal.diagnostic.outbound_queue_item_id).toBe(genesisId);
        expect(terminal.diagnostic.recovery_record).toEqual(damaged);
        expect(terminal.diagnostic.accepted_winner).toEqual({ kind: "original", acceptance: damaged.accepted_genesis });
        expect(terminal.diagnostic.recovery_queue_items.some((item: Record<string, any>) => item.submission.event_id === genesisId)).toBe(true);
        expect(terminal.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toHaveLength(0);
        expect(terminal.ready_receipt).toBeUndefined();
        await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
        await expect(creator.page.locator(".creator-mls-retry-button")).toHaveCount(0);
        await expect(creator.page.locator(".kanban-column").filter({ hasText: listTitle }).first().locator(".add-card-button")).toBeDisabled();
        const createCount = submittedCreateIds.size;
        await creator.page.reload({ waitUntil: "domcontentloaded" });
        await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
        const reopened = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
        expect(reopened.diagnostic).toEqual(terminal.diagnostic);
        expect(reopened.intent).toEqual(terminal.intent);
        expect(reopened.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toHaveLength(0);
        await expect(creator.page.locator(".kanban-column").filter({ hasText: listTitle }).first().locator(".add-card-button")).toBeDisabled();
        expect(submittedCreateIds.size).toBe(createCount);
        expect(submittedGenesisIds.size).toBe(genesisCount);
        await stepShot(creator.page, testInfo, "C-quarantined-original-survives-reload-with-closed-send-gate");
      }
    } catch (error) {
      if (cut === "quarantine_write_failure") {
        const counters = await creator.page.evaluate(() => {
          const value = (window as any).__creatorQuarantineWriteCut;
          const count = (key: string) => Number.isSafeInteger(value?.[key]) && value[key] >= 0 ? value[key] : null;
          return {
            installed: value?.installed === true,
            query_present: value?.queryPresent === true,
            encrypt_calls: count("encryptCalls"),
            vault_calls: count("vaultCalls"),
            quarantine_calls: count("quarantineCalls"),
            write_failed: (window as any).__creatorQuarantineWriteFailed === true,
          };
        }).catch(() => ({ unavailable: true }));
        const file = testInfo.outputPath("creator-quarantine-write-counters.json");
        await writeFile(file, JSON.stringify(counters));
        await testInfo.attach("creator-quarantine-write-counters", { path: file, contentType: "application/json" });
      }
      const records = await readCreatorRecords(creator.page, true).catch(() => []);
      const retryButton = creator.page.locator(".creator-mls-retry-button");
      const retryButtonCount = await retryButton.count().catch(() => 0);
      const publicRetryState = {
        retry_button_count: retryButtonCount,
        retry_button_enabled: retryButtonCount === 1 && await retryButton.isEnabled().catch(() => false),
        durable_state_counts: Object.fromEntries(["rejected", "ready", "quarantined"].map(state =>
          [state, records.filter(record => record.state === state).length])),
      };
      const publicRetryFile = testInfo.outputPath("creator-retry-public-failure.json");
      await writeFile(publicRetryFile, JSON.stringify(publicRetryState));
      await testInfo.attach("creator-retry-public-failure", { path: publicRetryFile, contentType: "application/json" });
      const retryStatus = await creator.page.locator(".creator-mls-retry").allTextContents().catch(() => []);
      const safeStatus = retryStatus.filter((text) =>
        !/bearer |recovery_key|mnemonic|access_token|dpop:|eyJ[A-Za-z0-9_-]+\./i.test(text));
      await testInfo.attach("safe-creator-failure-coordinates", { contentType: "application/json",
        body: JSON.stringify({ cut, retryStatus: safeStatus,
          quarantineWriteCut: cut === "quarantine_write_failure"
            ? await creator.page.evaluate(() => (window as any).__creatorQuarantineWriteCut ?? null).catch(() => null)
            : undefined,
          records: records.map((record) => ({
          scope: record.intent.effective_scope, state: record.state,
          rejectionReason: record.rejection?.reason_code,
          quarantineReason: record.diagnostic?.reason_code,
          accepted: record.accepted_genesis?.accepted.event.event_id,
          winner: record.winner?.accepted.event.event_id,
          checkpoints: record.checkpoint_coordinates,
          queue: (record.queue_items ?? []).map((item: Record<string, any>) => ({
            kind: item.submission.request.event?.kind, status: item.status,
          })),
        })) }, null, 2) });
      throw error;
    } finally {
      await creator.close();
    }
  });
  }

  for (const fault of [undefined, "commit-response-lost", "welcome-before-durable", "welcome-response-lost", "retryable-unavailable", "private-state-blocked", "late-transition-tail", "card-before-send", "card-create-response-lost", "card-move-response-lost", "station-restart", "member-leave", "member-revoke", "late-join-since-join", "late-join-full-history", "history-after-501", "requests-websocket", "requests-http-fallback", "calendar-location"] as const) {
    test("bob joins an MLS-encrypted realm and decrypts alice's encrypted card content; survives reload; bob's own card projects back to alice" + (fault === "calendar-location" ? "; encrypted calendar location survives member cold recovery" : fault ? `; recovers ${fault}` : "") + (!fault || fault === "calendar-location" ? " @community-collaboration-gate" : ""), async ({
      browser,
      request,
    }, testInfo) => {
      // The full two-browser MLS flow (recovery-key setup, create, board+card,
      // encrypt, invite, Welcome, join, cross-member decrypt, reload, reverse
      // direction) does not fit the 180s default — mirror the sibling MLS browser
      // budget so it does not time out mid-flow.
      // This branch commits 501 individually signed Strands before running
      // the same browser recovery and cross-member write checks as the others.
      test.setTimeout(fault === "history-after-501" ? 1_800_000 : 600_000);

      const lateJoin = fault === "late-join-since-join" || fault === "late-join-full-history";
      const stamp = Date.now();
      const [aliceSession, bobSession] = await Promise.all([
        createDpopUserSession(request, "xmenc-alice"),
        createDpopUserSession(request, "xmenc-bob"),
      ]);
      if (!aliceSession || !bobSession) {
        // Do not silently green-skip the crown-jewel cross-member decrypt path on
        // the joint harness; fail loud when the stack is declared present.
        assertJointStackNotRequired(
          "cross-member encrypted kanban requires coauth DPoP session-grant login",
        );
        test.skip(
          true,
          "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
        );
        return;
      }

      const alice = aliceSession.user;
      const bob = bobSession.user;
      const profileName = `cotest-card-placement-${stamp}`;
      const profile = fault?.startsWith("card-") ? path.join(os.tmpdir(), profileName) : undefined;
      const readerProfileName = `cotest-history-reader-${stamp}`;
      const readerProfile = fault === "history-after-501"
        ? path.join(os.tmpdir(), readerProfileName) : undefined;
      const costs: Array<{ reader: string; cost: ReturnType<typeof observeRequestCost> }> = [];
      let subscriptionCut: Awaited<ReturnType<typeof installSubscriptionCut>> | undefined;
      const requestCase = fault === "requests-websocket" || fault === "requests-http-fallback";
      const observeAlice = async (page: Page) => {
        costs.push({ reader: "alice", cost: observeRequestCost(page) });
        if (requestCase) subscriptionCut = await installSubscriptionCut(page, fault === "requests-http-fallback");
      };
      const aliceFlow = await openDpopUserPageFromSession(browser, aliceSession,
        { persistentUserDataDir: profile, beforeNavigate: observeAlice });
      expect(aliceFlow).toBeTruthy();
      let alicePage = aliceFlow!.page;
      const currentAliceGrant = () => alicePage.currentSessionGrant();
      let bobPage: JointUserPage | undefined;
      let readerSession = bobSession;
      let carolPage: JointUserPage | undefined;
      let outboundFault: Awaited<ReturnType<typeof installMlsOutboundFault>> | undefined;
      let cardFault: Awaited<ReturnType<typeof installCardPlacementFault>> | undefined;
      const privateClaimQuery = /\/_arkret\/self\/keys\/keypackages\/claims\/query(?:\?.*)?$/;
      let privateClaimRouteOwner: Page | undefined;
      let historyStage = "before-seed";
      let preJoinPosition = 0;
      let holdPrivateState = fault === "private-state-blocked";
      let privateReadCuts = 0;

      const boardTitle = `Enc XM Board ${stamp}`;
      const listTitle = `Todo-${stamp}`;
      const aliceCard = `Alice secret card ${stamp}`;
      const aliceDescription = `Alice private detail ${stamp}`;
      const bobCard = `Bob reply card ${stamp}`;
      const bobDescription = `Bob private reply ${stamp}`;
      const bobEditOfAliceCard = `Bob edited Alice card ${stamp}`;
      const aliceEditOfBobCard = `Alice edited Bob card ${stamp}`;
      let retainedBoard: { boardId: string; listId: string; eventId: string; streamPosition: number } | undefined;

      try {
        // The session opener already bootstraps Home. A second hard navigation
        // interrupts its first backup publication before this flow has begun.
        await alicePage.completeRecoveryKeySetupIfPrompted();
        await alicePage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(aliceSession.recoveryKey), "Alice retains her confirmed account Recovery Key").toBe(true);
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);

        // 1) Alice creates an EMPTY realm, then activates it with accepted MLS Genesis.
        const realmId = await alicePage.createRealm({
          title: `Encrypted XM Kanban ${stamp}`,
          discoverability: "listed",
          joinRule: "invite",
          historyAccess: fault === "late-join-full-history" ? "all_history_for_current_members" : "since_join",
          mlsActivated: true,
        });
        // First MLS use can require the already confirmed account Recovery
        // Key to seal its new checkpoint secret. Complete the real backup,
        // rather than hiding a modal or treating an optimistic Realm as ready.
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
        let prejoinBoard: string | undefined;
        if (lateJoin) {
          prejoinBoard = await buildEncryptedBoardListCard(alicePage.page, realmId, boardTitle, listTitle, aliceCard);
          await addBoardList(alicePage.page, `Doing-${stamp}`);
          await expect(alicePage.page.locator(".kanban-column-title").filter({ hasText: `Doing-${stamp}` })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-column").filter({ hasText: listTitle }).locator(".board-column-header-actions .badge")).toHaveText("1");
        }
        if (fault === "history-after-501") {
          const receipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return event?.realm_id === realmId && event?.kind === "ak.space.create" && event.payload?.object?.kind === "board";
          }, { timeout: 120_000 });
          const listReceipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return event?.realm_id === realmId && event?.kind === "ak.space.create" && event.payload?.object?.kind === "list";
          }, { timeout: 120_000 });
          const boardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            `Retained board ${stamp}`, `Retained list ${stamp}`, "unused", false);
          await expect(alicePage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeEnabled();
          const response = await receipt;
          const event = response.request().postDataJSON().event as Record<string, unknown>;
          const outcome = await response.json();
          assertAuthoritySubmitOutcome(outcome, event, "pre-join retained Board");
          expect(retypeEventDerivedId(String(event.event_id), "space")).toBe(boardId);
          const listResponse = await listReceipt;
          const listEvent = listResponse.request().postDataJSON().event as Record<string, unknown>;
          assertAuthoritySubmitOutcome(await listResponse.json(), listEvent, "pre-join retained List");
          const listId = retypeEventDerivedId(String(listEvent.event_id), "space");
          expect(listId).toMatch(/^ak:space:/);
          await expect(alicePage.page.getByRole("button", { name: `Retained list ${stamp} (${listId})`, exact: true })).toBeVisible();
          retainedBoard = { boardId, listId: listId!, eventId: String(event.event_id), streamPosition: Number(outcome.commit.stream_position) };
          const preJoin = await seedKanbanHistory(request,
            { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          preJoinPosition = preJoin.last_seed_position;
          expect(preJoinPosition).toBeGreaterThan(500);
          await testInfo.attach("kanban-501-before-membership.json", {
            contentType: "application/json", body: JSON.stringify(preJoin) });
        }
        await grantInviteConsentArkret(
          request,
          bobSession.grantJwt,
          bob,
          alice.id,
        );

        // 2) Invite Bob before his browser has completed the founding-device
        // bootstrap or published a KeyPackage. The invite must persist even
        // though immediate MLS admission is deferred.
        // Bob has not published a receive policy yet. His deliberately shared
        // locator supplies the high-trust introduction the default requires;
        // a bare address would correctly enter quarantine even with consent.
        const bobLocatorToken = await issueInviteLocatorToken(request, bobSession.grantJwt);
        const inviteStatus = await alicePage.inviteFromAdmin(
          realmId,
          bob.id,
          bob.id,
          { token: bobLocatorToken },
        );
        expect(
          inviteStatus,
          "the Realm invite must persist while Bob has no claimable KeyPackage",
        ).toContain("invited");
        expect(inviteStatus).not.toContain("MLS Welcome queued");

        // Bob now completes the atomic PCR create + founding-device authorization.
        // This publishes his real event-signer KeyPackage after the invite already
        // exists, exercising the deferred Welcome reconciliation path.
        let bobPrejoinOriginalReads = 0;
        const observeBob = async (page: Page) => {
            costs.push({ reader: "bob", cost: observeRequestCost(page) });
            // A since-join member recovers from signed current and its Welcome,
            // not the creator's position-zero original. Observe the real scan
            // without intercepting or replacing any authority response.
            page.on("request", request => {
              if (request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/streams/scan") return;
              const body = request.postDataJSON();
              if (body?.realm_id === realmId && body?.stream_ref?.kind === "realm"
                  && body.stream_ref.realm_id === realmId
                  && body.before_position === 1 && body.limit === 1) {
                bobPrejoinOriginalReads += 1;
              }
            });
          };
        const bobFlow = await openDpopUserPageFromSession(browser, bobSession,
          { persistentUserDataDir: readerProfile, beforeNavigate: observeBob });
        expect(bobFlow).toBeTruthy();
        bobPage = bobFlow!.page;
        await bobPage.completeRecoveryKeySetupIfPrompted();
        await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(bobSession.recoveryKey), "Bob retains his confirmed account Recovery Key").toBe(true);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);

        // 3) Bob JOINS before any board content exists. This matters twice over:
        //    under history_access=since_join, coland crops pre-join events from
        //    bob's view; and under MLS forward secrecy, bob has no key for epochs
        //    that predate his membership. So content alice creates AFTER this point
        //    is the content bob can legitimately both see and decrypt. (Pre-join
        //    history sharing is a separate, optional capability — not the core
        //    cross-member collaboration path this test exercises.)
        if (fault === "commit-response-lost" || fault === "welcome-before-durable" || fault === "welcome-response-lost" || fault === "retryable-unavailable") {
          outboundFault = await installMlsOutboundFault(alicePage.page, realmId, fault);
        }
        if (holdPrivateState) {
          await bobPage.page.route(privateClaimQuery, async (route) => {
            if (holdPrivateState) {
              privateReadCuts += 1;
              await route.abort("failed");
            } else {
              await route.continue();
            }
          });
          privateClaimRouteOwner = bobPage.page;
        }
        let membershipPosition: number | undefined;
        if (requestCase || fault === "history-after-501") {
          historyStage = "private-membership";
          const admission = await acceptPrivateRealmInvitation(alicePage, bobPage, realmId);
          membershipPosition = admission.stream_position;
          if (fault === "history-after-501") {
            expect(admission.stream_position).toBeGreaterThan(preJoinPosition);
            await testInfo.attach("kanban-after-501-membership-commit.json", {
              contentType: "application/json", body: JSON.stringify(admission) });
          }
        } else {
          await bobPage.acceptInvite(realmId);
        }
        if (outboundFault) {
          await outboundFault.waitForCut();
          if (fault === "retryable-unavailable") await alicePage.page.waitForTimeout(1_500);
          // Destroy the sender's wasm runtime while the real transport remains
          // cut. Recovery must reload the original durable saga and signed IDs.
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await outboundFault.restore();
        }
        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
        } else if (holdPrivateState) {
          await openPendingTimeline(bobPage, realmId);
        } else {
          await bobPage.gotoTimelineRealm(realmId);
        }
        await waitForMlsCommit(request, realmId, bob.id, currentAliceGrant, 1, membershipPosition);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await bobPage.completeRecoveryKeySetupIfPrompted();

        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
          const column = bobPage.page.locator(".kanban-column").filter({ has: bobPage.page.locator(".kanban-column-title", { hasText: listTitle }) });
          const cards = column.locator(".kanban-card");
          const counter = column.locator(".board-column-header-actions .badge");
          const baseline = fault === "late-join-full-history" ? 1 : 0;
          await expect(column).toBeVisible({ timeout: 120_000 });
          const second = bobPage.page.locator(".kanban-column").filter({ hasText: `Doing-${stamp}` });
          await expect(second.locator(".board-column-header-actions .badge")).toHaveText("0");
          await expect(cards).toHaveCount(baseline, { timeout: 120_000 });
          await expect(counter).toHaveText(String(baseline));
          if (baseline) await expect(cards).toHaveText(new RegExp(aliceCard), { timeout: 120_000 });
          await stepShot(bobPage.page, testInfo, "bob-after-late-join");

          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.strand.create", "ak.strand.move"],
          });
          const endpoint = "**/_arkret/self/events";
          let release!: () => void;
          const gate = new Promise<void>(resolve => { release = resolve; });
          let held = false;
          await bobPage.page.route(endpoint, async route => {
            const req = route.request();
            if (req.method() === "POST" && decodeIngressEvents(req.postData()).some(event => event.kind === "ak.strand.create")) {
              held = true;
              await gate;
            }
            await route.continue();
          });
          try {
            await submitBoardCardDraft(column, bobCard);
            await expect.poll(() => held, { timeout: 45_000 }).toBe(true);
            await expect(cards.filter({ hasText: bobCard })).toHaveClass(/\bis-draft\b/);
            await expect(cards).toHaveCount(baseline + 1);
            await expect(counter).toHaveText(String(baseline + 1));
            await stepShot(bobPage.page, testInfo, "bob-card-awaiting-sync");
          } finally {
            release();
          }
          await expect(cards.filter({ hasText: bobCard })).not.toHaveClass(/\bis-draft\b/, { timeout: 120_000 });
          await expect(cards).toHaveCount(baseline + 1);
          await expect(counter).toHaveText(String(baseline + 1));
          await bobPage.page.unroute(endpoint);
          return;
        }

        // 4) Alice builds the board + encrypted card AFTER bob is a member, so it is
        //    post-join shared content for bob.
        if (fault === "history-after-501") {
          // Keep the reader offline through the whole seed and Card creation.
          // Restart this exact device with its own durable provider state.
          // Account recovery cannot recreate discarded endpoint MLS secrets
          // or give a newly admitted endpoint an earlier epoch (§10.2).
          await bobPage.gotoTimelineRealm(realmId);
          await expect(bobPage.page.locator(".realm-header .realm-encryption-indicator"))
            .toHaveClass(/security-state-badge--encrypted/);
          await bobPage.page.locator(".chat-input").fill("History checkpoint readiness");
          await expect(bobPage.page.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
          await bobPage.page.locator(".chat-input").fill("");
          readerSession = { ...bobSession, ...await bobPage.currentSessionGrantOptions() };
          await bobPage.close();
          bobPage = undefined;
          historyStage = "seed";
          const proof = await seedKanbanHistory(request, { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          await testInfo.attach("kanban-501-real-history-seed.json", {
            contentType: "application/json", body: JSON.stringify(proof) });
          historyStage = "create-board-list-card";
        }
        let latestCardEventId: string | undefined;
        let historyTailAfterPosition: number | null = null;
        const observeCard = (request: import("@playwright/test").Request) => {
          if (!(fault === "history-after-501" || requestCase) || request.method() !== "POST"
              || new URL(request.url()).pathname !== "/_arkret/self/events") return;
          const event = request.postDataJSON()?.event;
          if (event?.realm_id === realmId && event?.kind === "ak.strand.create"
              && event.payload?.object?.tracks?.synthesis?.profile === "kanban_card") {
            expect(latestCardEventId === undefined || latestCardEventId === event.event_id).toBe(true);
            latestCardEventId = event.event_id;
          }
        };
        alicePage.page.on("request", observeCard);
        if (fault === "card-before-send" || fault === "card-create-response-lost" || fault === "card-move-response-lost") {
          cardFault = await installCardPlacementFault(alicePage.page, realmId, fault, aliceCard);
        }
        const boardId = await buildEncryptedBoardListCard(
          alicePage.page,
          realmId,
          boardTitle,
          listTitle,
          aliceCard,
          true,
          undefined,
          cardFault ? async () => {
            const proof = await cardFault!.restartAtCut(profile ? async installObserver => {
              const resumed = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
              await alicePage.close();
              alicePage = await openUserPage(browser, alice, {
                ...canonicalSessionOptions(resumed),
                persistentUserDataDir: profile,
                resumePersistentProfile: true,
                beforeNavigate: async page => {
                  await observeAlice(page);
                  installObserver(page);
                },
              });
              return alicePage.page;
            } : undefined);
            expect(proof.browser_process_restarted).toBe(true);
            await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
            await testInfo.attach("card-placement-runtime-cut.json", { contentType: "application/json", body: JSON.stringify(proof) });
            return alicePage.page;
          } : undefined,
        );
        alicePage.page.off("request", observeCard);
        if (fault === "history-after-501") {
          historyStage = "capture-card-event";
          expect(typeof latestCardEventId).toBe("string");
          const writer = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
          for (const [name, reader] of [["alice", writer], ["bob", readerSession]] as const) {
            historyStage = `${name}-history-tail`;
            const proof = await proveKanbanHistoryTail(request, reader, realmId, latestCardEventId!,
              name === "bob" ? retainedBoard : undefined);
            if (name === "bob") historyTailAfterPosition = proof.next_page_after_position;
            await testInfo.attach(`kanban-history-tail-${name}.json`, {
              contentType: "application/json", body: JSON.stringify(proof) });
          }
          historyStage = "write-encrypted-description";
        }
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-exact-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
        await addEncryptedDescription(
          alicePage.page,
          aliceCard,
          aliceDescription,
        );
        if (fault === "history-after-501") {
          historyStage = "open-cold-reader";
          const fresh = await openDpopUserPageFromSession(browser, readerSession,
            { persistentUserDataDir: readerProfile, resumePersistentProfile: true,
              beforeNavigate: observeBob });
          expect(fresh).toBeTruthy();
          bobPage = fresh!.page;
          await bobPage.completeRecoveryKeySetupIfPrompted();
          await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
          expect(retainedBoard).toBeTruthy();
          historyStage = "verify-retained-board";
          await bobPage.page.goto(`/kanban/${realmId}/board/${retainedBoard!.boardId}`, { waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".kanban-column")).toHaveCount(1);
          // Opening a local draft is not a capability. Prove the authority
          // boundary with a real, valid signed create before any write grant.
          await expect(bobPage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeVisible();
          const beforeDeniedCreate = await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId);
          const deniedCreatedAt = new Date().toISOString();
          const deniedCreate = signedEventEnvelope({ actorId: bob.id, realmId,
            kind: "ak.strand.create", createdAt: deniedCreatedAt,
            payload: { object: { schema: "ak.schema.strand.v1", realm_id: realmId,
              tracks: { discussion: { enabled: true, is_primary: true, profile: "discussion" } },
              created_by: accountActorId(bob.id), created_at: deniedCreatedAt } },
          });
          const submitUrl = `${colandBaseUrl()}/_arkret/self/events`;
          const denied = await request.post(submitUrl, {
            headers: { ...authHeaders(await bobPage!.currentSessionGrant(), "POST", submitUrl), "content-type": "application/json" },
            data: canonicalJson({ event: deniedCreate }),
          });
          expect(denied.status(), "membership alone must not authorize Strand creation").toBe(403);
          expect(wireErrCode(await denied.json())).toBe("capability_denied");
          expect(await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId),
            "the denied signed create must leave the governing stream unchanged").toEqual(beforeDeniedCreate);
          // Space current retains structural identity and encrypted metadata.
          // history-visibility §4 gives a new member no pre-join MLS secrets;
          // realm-and-space §3.2.1 forbids a plaintext title mirror.
          const retainedList = bobPage.page.locator(".kanban-column-title")
            .and(bobPage.page.getByRole("button", { name: `Retained list ${stamp} (${retainedBoard!.listId})`, exact: true }));
          await expect(retainedList).toHaveCount(1, { timeout: 120_000 });
          await expect(retainedList).toBeVisible();
          await testInfo.attach("kanban-history-fresh-reader.json", { contentType: "application/json",
            body: JSON.stringify({ reader_closed_before_seed: true, original_device_restarted_after_card_commit: true,
              own_durable_mls_provider_retained: true, send_gate_ready_before_seed: true,
              unauthorized_signed_create_rejected_without_commit: true,
              no_product_current_or_history_cache_copied: true,
              pre_join_board_and_list_retained_by_current: true, pre_join_board_id: retainedBoard!.boardId }) });
        }
        if (!bobPage) throw new Error("reader did not open after encrypted Card creation");
        historyStage = "verify-delivery-and-decrypt";
        await stepShot(alicePage.page, testInfo, "A-alice-encrypted-card");

        // 4b) Cross-member DELIVERY gate (isolates coland delivery from inkson
        //     projection): coland MUST surface alice's post-join board Space create
        //     on bob's own realm events feed — the same feed the kanban backfill
        //     ingests. If the board id is absent here, the bug is coland-side
        //     Space delivery/visibility; if present but the board never appears in
        //     bob's UI below, the bug is inkson's board projection.
        await expect
          .poll(
            async () => {
              const url = `${colandBaseUrl()}/_arkret/self/streams/scan`;
              const resp = await request.fetch(url, {
                method: "POST",
                data: canonicalJson({
                  realm_id: realmId,
                  stream_ref: { kind: "realm", realm_id: realmId },
                  after_position: historyTailAfterPosition,
                  limit: 500,
                }),
                headers: {
                  "content-type": "application/json",
                  ...selfPathGrantHeaders({
                    deviceKey: bobSession.deviceKey,
                    grantJwt: await bobPage!.currentSessionGrant(),
                    method: "POST",
                    url,
                  }),
                },
              });
              if (resp.status() !== 200) return `status ${resp.status()}`;
              return JSON.stringify(await resp.json());
            },
            {
              timeout: 60_000,
              intervals: [1_000, 2_000, 5_000],
              message: `coland never delivered alice's board Space (${boardId}) to bob's realm events feed — cross-member Space delivery/visibility gap (not a inkson projection issue)`,
            },
          )
          .toContain(boardId);

        // 5) THE CORE ASSERTION: bob opens the board and decrypts alice's private
        //    card content.
        const firstReaderCost = costs.filter(entry => entry.reader === "bob").at(-1)!.cost;
        const firstBoardStart = firstReaderCost.mark();
        await openReaderBoard(bobPage, realmId, boardId, holdPrivateState ? "Title pending sync" : boardTitle);
        if (holdPrivateState) {
          await expect.poll(() => privateReadCuts, { timeout: 90_000 }).toBeGreaterThan(0);
          // The cut withholds the Welcome claim, not independently authorized
          // history DEKs. content-history §4 allows exact metadata readback
          // without installing MLS private state or enabling fresh writes.
          const committedList = bobPage.page.locator(".kanban-column");
          await expect(committedList).toHaveCount(1, { timeout: 90_000 });
          await expect(committedList).toBeVisible({ timeout: 90_000 });
          const acceptedStructure = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
          expect(acceptedStructure.truncated).toBe(false);
          const acceptedLists = acceptedStructure.events.filter(event => {
            const object = (event.payload as { object?: { kind?: string; parent_space_id?: string } } | undefined)?.object;
            return event.kind === "ak.space.create" && object?.kind === "list" && object.parent_space_id === boardId;
          });
          expect(acceptedLists).toHaveLength(1);
          expect(sdkEventDerivedObjectId(acceptedLists[0])).toMatch(/^ak:space:/);
          expect(decodeURIComponent(new URL(bobPage.page.url()).pathname)).toBe(`/kanban/${realmId}/board/${boardId}`);
          let historyProof: ReturnType<typeof contentHistoryProof>;
          const historyDeadline = Date.now() + 90_000;
          await expect.poll(async () => {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            const source = scan.events.find(event => event.kind === "ak.space.create"
              && sdkEventDerivedObjectId(event) === boardId);
            if (!source) return false;
            historyProof = contentHistoryProof(scan, {
              realmId, sourceEventId: String(source.event_id), sourceKind: "ak.space.create", issuerActor: accountActorId(alice.id),
              recipientActor: accountActorId(bob.id), recipientDeviceId: bob.deviceId,
            });
            return !!historyProof;
          }, { timeout: Math.max(1, historyDeadline - Date.now()),
            message: "an accepted exact Board metadata grant remains readable while the Welcome claim is cut" }).toBe(true);
          const { source, request: originalRequest, grant } = historyProof!;
          expect(canonicalJson(source).includes(boardTitle), "the original Board wire never contains its private title").toBe(false);
          await expect(bobPage.page.locator(".kanban-panel")).toContainText(boardTitle,
            { timeout: Math.max(1, historyDeadline - Date.now()) });
          // A Board key never authorizes another object. If later metadata is
          // already visible, require its own exact accepted grant immediately;
          // do not wait for a future grant to excuse an unauthorized disclosure.
          const panel = bobPage.page.locator(".kanban-panel");
          const listVisible = await committedList.evaluate((node, title) => node.textContent?.includes(title) === true, listTitle);
          const cardVisible = await panel.evaluate((node, title) => node.textContent?.includes(title) === true, aliceCard);
          if (listVisible || cardVisible) {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            for (const item of [
              { visible: listVisible, eventId: acceptedLists[0]!.event_id, kind: "ak.space.create" as const },
              { visible: cardVisible, eventId: latestCardEventId, kind: "ak.strand.create" as const },
            ]) {
              if (!item.visible) continue;
              expect(typeof item.eventId === "string", "visible metadata must retain its original source").toBe(true);
              const proof = contentHistoryProof(scan, {
                realmId, sourceEventId: String(item.eventId), sourceKind: item.kind,
                issuerActor: accountActorId(alice.id), recipientActor: accountActorId(bob.id),
                recipientDeviceId: bob.deviceId,
              });
              expect(!!proof, "no private List or Card metadata without its own exact accepted grant").toBe(true);
            }
          }
          await expect(committedList.locator(".add-card-button")).toBeDisabled();
          await testInfo.attach("private-welcome-history-key-cut.json", { contentType: "application/json",
            body: JSON.stringify({ request_event_id: originalRequest.event_id,
              grant_event_id: grant.event_id, source_event_id: source.event_id,
              content_path: "/payload/object/encrypted_metadata", exact_request_binding: true,
              board_metadata_decrypted: true, private_claim_still_cut: holdPrivateState,
              fresh_card_write_disabled: true }) });
          await openPendingTimeline(bobPage, realmId);
          await expect(bobPage.page.locator(".chat-panel")).toHaveClass(/\binitial-sync-pending\b/);
          holdPrivateState = false;
          await bobPage.page.unroute(privateClaimQuery);
          privateClaimRouteOwner = undefined;
          await expect(bobPage.page.locator(".chat-panel")).toHaveClass(/\binitial-sync-complete\b/, { timeout: 120_000 });
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
        }
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await testInfo.attach("kanban-first-reader-display-cost.json", { contentType: "application/json",
          body: JSON.stringify({ first_board_decrypt_ms: firstReaderCost.mark() - firstBoardStart,
            browser: await firstReaderCost.snapshot(firstBoardStart) }) });
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "B-bob-decrypted-card");

        // 5) Reload survival: the decrypted card must not flash-then-vanish when
        //    the live refresh clobbers the bootstrap backfill.
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await readyReaderBoard(bobPage, boardId, boardTitle);
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "C-bob-card-survives-reload");
        expect(bobPrejoinOriginalReads,
          "late-member decrypt and reload must not depend on the prejoin founding original (Inkson #37)")
          .toBe(0);

        if (fault === "calendar-location") {
          const location = `Private community entrance ${stamp}`;
          const openCalendar = async (reader: JointUserPage) => {
            await dismissRecoveryNags(reader);
            await reader.page.locator(".kanban-card").filter({hasText: aliceCard}).first().click();
            const detail = reader.page.locator(".card-detail-modal");
            await expect(detail).toBeVisible();
            return detail.locator(".card-detail-calendar");
          };
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const creatorCalendar = await openCalendar(alicePage);
          await creatorCalendar.locator("button.card-detail-calendar-edit").click();
          const editor = alicePage.page.locator(".card-detail-calendar-editor-dialog");
          await expect(editor).toBeVisible();
          await editor.locator(".card-detail-calendar-start-input input").fill("2026-10-31T13:20:00");
          await editor.locator(".card-detail-calendar-end-input input").fill("2026-10-31T16:30:00");
          await editor.locator(".card-detail-calendar-timezone-input input").fill("Asia/Shanghai");
          await editor.locator(".card-detail-calendar-location-input input").fill(location);
          const write = alicePage.page.waitForResponse(response => {
            if (response.request().method() !== "POST" ||
                new URL(response.url()).pathname !== "/_arkret/self/events") return false;
            const event = response.request().postDataJSON()?.event;
            return event?.realm_id === realmId && event?.kind === "ak.strand.update";
          }, {timeout: 120_000});
          await editor.locator(".card-detail-save-button").click();
          const response = await write;
          expect(response.status(), await response.text()).toBeLessThan(400);
          expect(response.request().postData()).not.toContain(location);
          await expect(creatorCalendar).toContainText(location, {timeout: 90_000});
          const memberCalendar = await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await bobPage.page.reload({waitUntil: "domcontentloaded"});
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription, location]);
          expect(bobPrejoinOriginalReads).toBe(0);
          await stepShot(bobPage.page, testInfo, "C-member-decrypted-calendar-location-after-reload");
          await bobPage.page.locator(".card-detail-close-button").click();
          await alicePage.page.locator(".card-detail-close-button").click();
        }

        if (fault === "late-transition-tail") {
          const carolSession = await createDpopUserSession(request, "xmenc-carol");
          expect(carolSession).toBeTruthy();
          const carol = carolSession!.user;
          await grantInviteConsentArkret(request, carolSession!.grantJwt, carol, alice.id);
          const locator = await issueInviteLocatorToken(request, carolSession!.grantJwt);
          expect(await alicePage.inviteFromAdmin(realmId, carol.id, carol.id, { token: locator })).toContain("invited");
          const flow = await openDpopUserPageFromSession(browser, carolSession!);
          expect(flow).toBeTruthy();
          carolPage = flow!.page;
          await carolPage.gotoHome();
          await carolPage.completeRecoveryKeySetupIfPrompted();
          await carolPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await carolPage.acceptInvite(realmId);
          await waitForMlsCommit(request, realmId, carol.id, currentAliceGrant, 2);
          await carolPage.gotoTimelineRealm(realmId);
          // Bob was not a new recipient of this Welcome. His durable epoch-one
          // group must apply the accepted tail, rather than borrow Carol's secret.
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await stepShot(bobPage.page, testInfo, "C2-bob-after-next-accepted-commit");
        }

        // Joining grants visibility, not collaboration authority. The owner
        // explicitly permits card creation/placement and Description editing;
        // the field constraint does not grant Synthesis or metadata editing.
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.create", "ak.strand.move"],
        });
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.update"],
          constraints: [{
            constraint_kind: "field_access",
            effect: "allow",
            evaluation_class: "stateless",
            allowed_write_fields: ["content", "encrypted_content"],
          }],
        });

        if (!fault || fault === "late-transition-tail" || cardFault) {
          // Both members must be able to edit the same accepted encrypted
          // Strand, rather than merely decrypt each other's own cards.
          await addEncryptedDescription(bobPage.page, aliceCard, bobEditOfAliceCard);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
        }

        // 6) Reverse direction: bob adds his own card; it must project back to
        //    alice (the admission fork historically broke BOTH directions).
        const bobColumn = bobPage.page
          .locator(".kanban-column")
          .filter({ hasText: listTitle })
          .first();
        await submitBoardCardDraft(bobColumn, bobCard);
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).toBeVisible({
          timeout: 45_000,
        });
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).not.toHaveClass(/(?:^|\s)is-draft(?:\s|$)/, { timeout: 120_000 });
        await addEncryptedDescription(bobPage.page, bobCard, bobDescription);

        await openReaderBoard(alicePage, realmId, boardId, boardTitle);
        await expect(
          alicePage.page.locator(".kanban-card").filter({ hasText: bobCard }),
          "bob's card must project back to alice (reverse cross-member sync)",
        ).toBeVisible({ timeout: 90_000 });
        await expect(
          alicePage.page
            .locator(".board-card-redacted")
            .filter({ hasText: bobCard }),
        ).toHaveCount(0);
        await assertCardDecrypts(alicePage, bobCard, bobDescription);
        await assertE2eeStorageIsHardened(alicePage.page, [bobDescription]);
        await stepShot(alicePage.page, testInfo, "D-alice-sees-bob-card");

        if (!fault || cardFault) {
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, bobCard, bobDescription);
          await addEncryptedDescription(alicePage.page, bobCard, aliceEditOfBobCard);
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, bobCard, aliceEditOfBobCard);
        }

        // 7) Raw wire stays ciphertext for the private body: the encrypted realm
        //    must never expose alice's description verbatim in the event log.
        const rawEventsUrl = `${colandBaseUrl()}/_arkret/self/streams/scan`;
        const rawEvents = await request.fetch(rawEventsUrl, {
          method: "POST",
          data: canonicalJson({
            realm_id: realmId,
            stream_ref: { kind: "realm", realm_id: realmId },
            after_position: historyTailAfterPosition,
            limit: 200,
          }),
          headers: {
            "content-type": "application/json",
            ...selfPathGrantHeaders({
              deviceKey: aliceSession.deviceKey,
              grantJwt: await currentAliceGrant(),
              method: "POST",
              url: rawEventsUrl,
            }),
          },
        });
        expect(rawEvents.status()).toBe(200);
        const rawEventBody = JSON.stringify(await rawEvents.json());
        expect(rawEventBody).not.toContain(aliceDescription);
        expect(rawEventBody).not.toContain(bobDescription);
        expect(rawEventBody).not.toContain(bobEditOfAliceCard);
        expect(rawEventBody).not.toContain(aliceEditOfBobCard);
        if (fault === "station-restart") {
          const proof = await restartRunnerStation(request);
          await testInfo.attach("kanban-station-process-restart.json", { contentType: "application/json", body: JSON.stringify(proof) });
          for (const reader of [alicePage, bobPage]) {
            await reader.page.reload({ waitUntil: "domcontentloaded" });
            await readyReaderBoard(reader, boardId, boardTitle);
            await assertCardDecrypts(reader, aliceCard, aliceDescription);
            await assertCardDecrypts(reader, bobCard, bobDescription);
          }
        }
        if (fault === "member-leave" || fault === "member-revoke") {
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard }).first().click();
          await bobPage.page.locator(".card-detail-tab-description").click();
          await expect(bobPage.page.locator(".card-description-panel")).toContainText(aliceDescription);
          const event = signedEventEnvelope({
            actorId: fault === "member-leave" ? bob.id : alice.id,
            realmId,
            kind: "ak.member.state",
            payload: { realm_id: realmId, member_id: { kind: "account", account_id: bobSession.accountId },
              membership: fault === "member-leave" ? "leave" : "ban",
              reason: "kanban_access_revocation" },
          });
          const outcome = await submitSignedEventApi(request,
            fault === "member-leave" ? await bobPage!.currentSessionGrant() : await currentAliceGrant(),
            event, { context: `real kanban ${fault}` });
          assertAuthoritySubmitOutcome(outcome, event, `real kanban ${fault}`);
          const terminalCommit = outcome.commit as Record<string, unknown>;
          expect(typeof terminalCommit.commit_id).toBe("string");
          const assertClosed = async () => {
            await expect(bobPage!.page.getByText(aliceDescription, { exact: false })).toHaveCount(0, { timeout: 90_000 });
            await expect(bobPage!.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(0);
            await expect(bobPage!.page.locator('.kanban-panel .add-card-button:enabled')).toHaveCount(0);
          };
          await assertClosed();
          await bobPage.page.addInitScript(({ description, title }) => {
            const probe = { private_content_observed: false, enabled_write_observed: false };
            (window as unknown as { __cotestRevocationProbe: typeof probe }).__cotestRevocationProbe = probe;
            const check = () => {
              if (document.body?.innerText.includes(description)
                  || Array.from(document.querySelectorAll('.kanban-card')).some(card => card.textContent?.includes(title))) {
                probe.private_content_observed = true;
              }
              if (document.querySelector('.kanban-panel .add-card-button:enabled')) {
                probe.enabled_write_observed = true;
              }
            };
            new MutationObserver(check).observe(document, { childList: true, subtree: true, characterData: true,
              attributes: true, attributeFilter: ["disabled"] });
            check();
          }, { description: aliceDescription, title: aliceCard });
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".shell.app")).toBeVisible({ timeout: 90_000 });
          await bobPage.page.waitForTimeout(5_000);
          await assertClosed();
          const cold = await bobPage.page.evaluate(() =>
            (window as unknown as { __cotestRevocationProbe: {
              private_content_observed: boolean; enabled_write_observed: boolean } }).__cotestRevocationProbe);
          expect(cold.private_content_observed).toBe(false);
          expect(cold.enabled_write_observed).toBe(false);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          await testInfo.attach("kanban-membership-terminal-ui.json", { contentType: "application/json",
            body: JSON.stringify({ fault, event_id: event.event_id, commit_id: terminalCommit.commit_id,
              open_detail_invalidated: true, reload_remains_closed: true,
              cold_start_probe: cold, remaining_member_still_decrypts: true }) });
        }
        if (requestCase) {
          // The ordinary two-member recovery keeps its 10-minute ceiling.
          // The subsequent workload has 40 real writes and 21 board switches.
          testInfo.setTimeout(testInfo.timeout + 480_000);
          const cost = costs.find(entry => entry.reader === "alice")!.cost;
          const lists = (snapshot: Awaited<ReturnType<typeof cost.snapshot>>) => snapshot.http.filter(row =>
            /\/_arkret\/self\/realms\/[^/]+\/(spaces|strands)$/.test(row.path));
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          if (fault === "requests-websocket") {
            await expect.poll(() => cost.boardReadsIdleFor(2_000), {
              timeout: 30_000, message: "initial Board inventory and historical proof reads must settle before replay",
            }).toBe(true);
          }
          const first = await cost.snapshot();
          await testInfo.attach("kanban-request-first.json", { contentType: "application/json", body: JSON.stringify(first) });
          if (fault === "requests-websocket") {
            expect(subscriptionCut!.proof().real_websocket_costs.some(socket => socket.opened_channels.some(channel =>
              channel.operation_id === "ak.self.account.stream.subscribe.v1"))).toBe(true);
            const steadyStart = cost.mark("same-cut");
            // A real holder preference update wakes the Account channel while
            // leaving the Board's accepted Realm cut unchanged.
            const key = "ak.dnd_schedule";
            await subscriptionCut!.repeatSameCut(key, async () => replaceAccountDataApi(
              request, await currentAliceGrant(), alice.id, key,
              { dnd: { enabled: false, schedule: {
                timezone: "Etc/UTC", tzdb_version: "2025b", all_day: true, periods: [],
              }, exceptions: [] } }, 0,
            ));
            await alicePage.page.waitForTimeout(2_000);
            const steady = await cost.snapshot(steadyStart);
            await testInfo.attach("kanban-request-same-cut-20.json", { contentType: "application/json", body: JSON.stringify(steady) });
            expect(lists(steady)).toHaveLength(0);
            expect(steady.http.filter(row => row.path === "/_arkret/self/streams/scan")).toHaveLength(0);
          } else {
            expect(subscriptionCut!.proof().rejected_real_connections).toBeGreaterThan(0);
            expect(first.http.some(row => isHttpSubscriptionPath(row.path))).toBe(true);
            expect((await subscriptionCut!.httpProof())?.successful ?? 0).toBeGreaterThan(0);
          }
          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.message.create"],
          });
          const ordinaryStart = cost.mark("ordinary-messages");
          const ordinary: string[] = [];
          let ordinaryCommit = "";
          let ordinaryHead: CommitStreamHead | undefined;
          await bobPage.gotoTimelineRealm(realmId);
          for (let index = 0; index < 20; index += 1) {
            const receipt = bobPage.page.waitForResponse(response => {
              const request = response.request();
              if (response.status() >= 300 || request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
              const event = request.postDataJSON()?.event;
              return event?.realm_id === realmId && event?.kind === "ak.message.create";
            }, { timeout: 90_000 });
            const [response] = await Promise.all([
              receipt,
              bobPage.sendTimelineMessage(realmId, `Net ordinary ${stamp}/${index}`),
            ]);
            const event = response.request().postDataJSON().event as Record<string, unknown>;
            const outcome = await response.json();
            assertAuthoritySubmitOutcome(outcome, event, `ordinary message ${index + 1}/20`);
            ordinary.push(String(event.event_id)); ordinaryCommit = String(outcome.commit.commit_id);
            ordinaryHead = { stream_ref: outcome.commit.stream_ref,
              stream_position: outcome.commit.stream_position, commit_id: outcome.commit.commit_id };
          }
          expect(new Set(ordinary).size).toBe(20);
          await testInfo.attach("kanban-request-ordinary-accepted-cut.json", {
            contentType: "application/json",
            body: JSON.stringify({ accepted_count: ordinary.length,
              final_event_id: ordinary.at(-1), final_commit_id: ordinaryCommit }),
          });
          const ordinaryDelivered = await subscriptionCut!.waitForCut(ordinary.at(-1)!, ordinaryCommit);
          await waitForDurableCurrentCut(alicePage.page, ordinaryHead!);
          const ordinaryCost = await cost.snapshot(ordinaryStart);
          expect(lists(ordinaryCost)).toHaveLength(0);
          await testInfo.attach("kanban-request-ordinary-messages-20.json", { contentType: "application/json",
            body: JSON.stringify({ accepted_messages: ordinary, delivered: ordinaryDelivered, browser: ordinaryCost }) });
          expect(typeof latestCardEventId).toBe("string");
          const cardId = retypeEventDerivedId(latestCardEventId!, "strand");
          const changedStart = cost.mark("real-lifecycle");
          const accepted: string[] = [];
          let lastCommitId = "";
          let lifecycleHead: CommitStreamHead | undefined;
          // Twenty real alternating lifecycle changes retain the same Card
          // identity and finish Active; none is a synthetic current response.
          for (let index = 0; index < 20; index += 1) {
            const event = signedEventEnvelope({ actorId: alice.id, realmId,
              kind: index % 2 === 0 ? "ak.strand.archive" : "ak.strand.restore",
              payload: { target_ref: cardId } });
            const outcome = await submitSignedEventApi(request, await currentAliceGrant(), event,
              { context: `kanban real lifecycle change ${index + 1}/20` });
            lastCommitId = String((outcome.commit as Record<string, unknown>).commit_id);
            const commit = outcome.commit as CommitStreamHead;
            lifecycleHead = { stream_ref: commit.stream_ref,
              stream_position: commit.stream_position, commit_id: commit.commit_id };
            accepted.push(String(event.event_id));
          }
          expect(new Set(accepted).size).toBe(20);
          const delivered = await subscriptionCut!.waitForCut(accepted.at(-1)!, lastCommitId);
          await waitForDurableCurrentCut(alicePage.page, lifecycleHead!);
          const deliveredHttpCost = await subscriptionCut!.httpProof();
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const changes = await cost.snapshot(changedStart);
          expect(Object.values(changes.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          expect(lists(changes)).toHaveLength(0);
          await testInfo.attach("kanban-request-real-changes-20.json", { contentType: "application/json", body: JSON.stringify(changes) });
          await testInfo.attach("kanban-request-transport-cut.json", { contentType: "application/json",
            body: JSON.stringify({ ...subscriptionCut!.proof(), accepted_lifecycle_events: accepted,
              delivered, http_stream_cost: deliveredHttpCost, final_original_card_decrypts: true }) });
          const otherCard = `Other board card ${stamp}`;
          const otherBoardTitle = `Other board ${stamp}`;
          const otherBoardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            otherBoardTitle, `Other list ${stamp}`, otherCard);
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          const switchingStart = cost.mark("board-switches");
          for (let index = 0; index < 20; index += 1) {
            await selectBoard(alicePage.page, realmId,
              index % 2 === 0 ? boardId : otherBoardId,
              index % 2 === 0 ? boardTitle : otherBoardTitle);
          }
          await selectBoard(alicePage.page, realmId, boardId, boardTitle);
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: otherCard })).toHaveCount(0);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const switching = await cost.snapshot(switchingStart);
          expect(lists(switching)).toHaveLength(0);
          expect(Object.values(switching.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          await testInfo.attach("kanban-request-rapid-board-switch.json", { contentType: "application/json",
            body: JSON.stringify({ user_board_switches: 21, final_target_content_verified: true,
              switch_elapsed_ms: switching.observed_ms - switchingStart, browser: switching }) });
        }
        outboundFault?.assertExactReplay();
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await expect(bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-final-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
      } catch (error) {
        if (fault === "history-after-501") {
          await testInfo.attach("kanban-history-recovery-stage.json", {
            contentType: "application/json", body: JSON.stringify({ stage: historyStage }),
          });
        }
        const records = await readCreatorRecords(alicePage.page, true).catch(() => []);
        const privateFailure = (detail: unknown) => {
          if (detail === "creator private cache has another Genesis ref") return "cache-genesis-ref";
          if (detail === "creator durable private cache differs from the winning unit") return "cache-private-unit";
          if (detail === "creator durable artifact/private state mismatch") return "artifact-private-mismatch";
          return "other-private-invariant";
        };
        await testInfo.attach("safe-creator-cross-member-failure-coordinates", {
          contentType: "application/json",
          body: JSON.stringify({ fault: fault ?? "ordinary", records: records.map(record => ({
            scope: record.intent.effective_scope, state: record.state,
            quarantineReason: record.diagnostic?.reason_code,
            invariant: record.diagnostic?.invariant,
            privateFailure: record.diagnostic ? privateFailure(record.diagnostic.invariant_detail) : undefined,
            lastState: record.diagnostic?.last_state,
            accepted: record.accepted_genesis?.accepted.event.event_id,
            checkpoints: record.checkpoint_coordinates,
          })) }, null, 2),
        });
        throw error;
      } finally {
        for (const [index, entry] of costs.entries()) {
          try {
            const name = `kanban-browser-cost-${entry.reader}-${index}.json`;
            const file = testInfo.outputPath(name);
            await writeFile(file, JSON.stringify(await entry.cost.snapshot()));
            await testInfo.attach(name, { path: file, contentType: "application/json" });
          } finally {
            entry.cost.dispose();
          }
        }
        holdPrivateState = false;
        if (privateClaimRouteOwner && !privateClaimRouteOwner.isClosed()) {
          await privateClaimRouteOwner.unroute(privateClaimQuery);
        }
        await outboundFault?.dispose();
        await cardFault?.dispose();
        await Promise.allSettled([
          bobPage?.close() ?? Promise.resolve(),
          carolPage?.close() ?? Promise.resolve(),
          alicePage.close(),
        ]);
        if (profile) {
          if (path.dirname(path.resolve(profile)) !== path.resolve(os.tmpdir()) || path.basename(profile) !== profileName) {
            throw new Error("card profile cleanup escaped its task temp directory");
          }
          await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
        if (readerProfile) {
          if (path.dirname(path.resolve(readerProfile)) !== path.resolve(os.tmpdir())
              || path.basename(readerProfile) !== readerProfileName) {
            throw new Error("history reader profile cleanup escaped its task temp directory");
          }
          await rm(readerProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
      }
    });
  }

});
