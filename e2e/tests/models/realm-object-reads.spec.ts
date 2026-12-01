import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { expect, test } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { addBoardList, boardSwitcher, filterCardAssignee, openNewBoard, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import {
  accountActorId,
  authHeaders,
  buildCapabilityGrantEnvelope,
  canonicalJson,
  canonicalTimestamp,
  createRealmApi,
  discoverRealmAuthorityRootRef,
  encryptedAccountDataValue,
  grantCapabilityEventApi,
  rawSubmitSignedEventApi,
  readCommitStreamHeadApi,
  retypeEventDerivedId,
  scanRealmStreamApi,
  signedEventEnvelope,
  submitSignedEventApi,
  typedId,
  wireErrCode,
} from "../../helpers/coland-api";
import {
  createDpopUserSession,
  issueUserSession,
  openDpopUserPage,
  pairSiblingDeviceSession,
} from "../../helpers/users";

async function durableRows(realm: string, controlRealm: string, oldKey: string): Promise<Record<string, number>> {
  for (const id of [realm, controlRealm]) expect(id).toMatch(/^ak:realm:[a-zA-Z0-9_-]{44}$/);
  expect(oldKey).toMatch(/^ak\.views\.private\.ak:view:[a-zA-Z0-9_-]{44}$/);
  const controls = process.env.COTEST_READONLY_DATABASE_CONTROLS;
  if (!controls) throw new Error("the managed Station's database lease is required");
  const lease = JSON.parse(readFileSync(join(controls, "server1.json"), "utf8"));
  expect(new URL(lease.public_url).origin).toBe(new URL(colandBaseUrl()).origin);
  const connection = new URL(lease.database_url);
  const inRealms = `realm_id IN ('${realm}', '${controlRealm}')`;
  const query = `BEGIN READ ONLY;
    SELECT json_build_object(
      'events', (SELECT count(*) FROM canonical_events WHERE ${inRealms}),
      'commits', (SELECT count(*) FROM realm_commits WHERE ${inRealms}),
      'grants', (SELECT count(*) FROM capability_grant_current_states WHERE ${inRealms}),
      'current_heads', (SELECT count(*) FROM current_state_heads WHERE ${inRealms}),
      'current_versions', (SELECT count(*) FROM current_state_versions WHERE ${inRealms}),
      'private_keys', (SELECT count(*) FROM account_datas WHERE account_data_key = '${oldKey}'),
      'private_changes', (SELECT count(*) FROM account_data_changes WHERE account_data_key = '${oldKey}')
    ); ROLLBACK;`;
  const { stdout } = await promisify(execFile)("psql", ["-XqtA", "-v", "ON_ERROR_STOP=1", "-c", query], {
    windowsHide: true, timeout: 30_000,
    env: { ...process.env, PGHOST: connection.hostname, PGPORT: connection.port || "5432",
      PGUSER: decodeURIComponent(connection.username), PGPASSWORD: decodeURIComponent(connection.password),
      PGDATABASE: decodeURIComponent(connection.pathname.slice(1)) },
  });
  return JSON.parse(stdout.trim());
}

test("Realm board remains shared after an authorized move and a read-only member refresh", async ({ browser, request }) => {
  test.setTimeout(360_000);
  const owner = await openDpopUserPage(browser, request, "shared-board-owner");
  const reader = await openDpopUserPage(browser, request, "shared-board-reader");
  if (!owner || !reader) throw new Error("real Station and Account Authority required");
  const editor = owner.page.page;
  const observer = reader.page.page;
  const retiredRequests: string[] = [];
  for (const page of [editor, observer]) {
    page.on("request", request => {
      if (/ak\.view\.(create|update|reconcile)|ak\.views\.private\./.test(request.url() + (request.postData() ?? ""))) {
        retiredRequests.push(request.method());
      }
    });
  }
  try {
    const realm = await owner.page.createRealm({
      title: "Team board", discoverability: "listed", joinRule: "invite", mlsActivated: false, seedMembers: [reader.user.id],
    });
    await reader.page.acceptInvite(realm);
    const ownerToken = await issueUserSession(request, owner.user);
    const readerToken = await issueUserSession(request, reader.user);
    await discoverRealmAuthorityRootRef(request, ownerToken, realm);
    await grantCapabilityEventApi(request, ownerToken, {
      ownerId: owner.user.id, subjectId: reader.user.id, realmId: realm,
      actions: ["ak.object.read_metadata", "ak.object.read_content", "ak.object.read_history"],
    });
    await editor.goto(`/kanban/${realm}`);
    await openNewBoard(editor);
    await editor.locator(".new-board-title-input input, .new-board-title-input textarea").fill("Shared board");
    await editor.locator(".create-board-space-button").click();
    const boardPath = () => /^\/kanban\/ak:realm:[^/]+\/board\/ak:space:[^/]+$/.test(decodeURIComponent(new URL(editor.url()).pathname));
    await expect(editor.locator(".board-create-dialog")).toHaveCount(0, { timeout: 45_000 });
    if (!boardPath()) {
      await boardSwitcher(editor).click();
      await editor.getByRole("menuitem", { name: "Shared board", exact: true }).click();
    }
    const first = await addBoardList(editor, "Open");
    await addBoardList(editor, "Done");
    for (const title of ["Shared card", "Second card"]) {
      await submitBoardCardDraft(first, title);
      const card = first.locator(".kanban-card").filter({ hasText: title });
      await expect(card).toBeVisible({ timeout: 120_000 });
      await expect(card).not.toHaveClass(/\bis-draft\b/, { timeout: 120_000 });
    }
    const route = decodeURIComponent(new URL(editor.url()).pathname);
    await observer.goto(route);
    await expect(observer.locator(".kanban-column").filter({ hasText: "Open" }).getByText("Shared card")).toBeVisible({ timeout: 120_000 });
    const scan = await scanRealmStreamApi(request, ownerToken, realm);
    const created = (kind: string, title: string) => {
      const event = scan.events.find(event => {
        const object = (event.payload as { object?: { title?: string; metadata?: { title?: string } } })?.object;
        return event.kind === `ak.${kind}.create` && (object?.title ?? object?.metadata?.title) === title;
      });
      expect(event, title).toBeDefined();
      return retypeEventDerivedId(String(event!.event_id), kind);
    };
    const strand = created("strand", "Shared card");
    const anchor = created("strand", "Second card");
    const source = created("space", "Open");
    const target = created("space", "Done");
    const initialRank = (card: string) => {
      const initial = scan.events.find(event => event.kind === "ak.strand.move"
        && (event.payload as { strand_id?: string })?.strand_id === card)?.payload as { rank: string; target_space_id: string };
      expect(initial).toMatchObject({ target_space_id: source, rank: expect.any(String) });
      return initial.rank;
    };
    const move = (actorId: string, card: string, from: string, oldRank: string, list: string, rank: string) => signedEventEnvelope({
      actorId, realmId: realm, kind: "ak.strand.move", payload: {
        board_space_id: created("space", "Shared board"), target_space_id: list, strand_id: card, rank,
        from_space_id: from, expected_position: { list_space_id: from, rank: oldRank },
      },
    });
    const checkBothBoards = async (titles: string[]) => {
      await Promise.all([editor.reload(), observer.reload()]);
      for (const page of [editor, observer]) {
        await expect(page.locator(".kanban-column").filter({ hasText: "Done" }).locator(".board-card-title"))
          .toHaveText(titles, { timeout: 120_000 });
      }
    };
    await submitSignedEventApi(request, ownerToken, move(owner.user.id, anchor, source, initialRank(anchor), target, "m"));
    await submitSignedEventApi(request, ownerToken, move(owner.user.id, strand, source, initialRank(strand), target, "z"));
    await checkBothBoards(["Second card", "Shared card"]);
    const reorder = signedEventEnvelope({
      actorId: owner.user.id, realmId: realm, kind: "ak.strand.reorder",
      payload: {
        board_space_id: created("space", "Shared board"), space_id: target, strand_id: strand, rank: "a",
        expected_position: { list_space_id: target, rank: "z" },
      },
    });
    await submitSignedEventApi(request, ownerToken, reorder);
    const reordered = await scanRealmStreamApi(request, readerToken, realm);
    expect(reordered.events.find(event => event.event_id === reorder.event_id)).toMatchObject({
      kind: "ak.strand.reorder", payload: reorder.payload,
    });
    await checkBothBoards(["Shared card", "Second card"]);
    const before = await readCommitStreamHeadApi(request, ownerToken, realm);
    const rejected = await rawSubmitSignedEventApi(request, readerToken, move(reader.user.id, strand, target, "a", source, "c"));
    expect(rejected.status(), await rejected.text()).toBe(403);
    expect(await readCommitStreamHeadApi(request, ownerToken, realm)).toEqual(before);
    await editor.locator(".kanban-card").filter({ hasText: "Shared card" }).click();
    const detail = editor.locator(".card-detail-modal");
    const sidebar = detail.locator(".card-detail-sidebar");
    await expect(sidebar).toBeAttached();
    if (!await sidebar.isVisible()) await detail.getByRole("button", { name: "Show details", exact: true }).click();
    await sidebar.getByRole("tab", { name: "Details", exact: true }).click();
    await sidebar.locator(".card-detail-assignee-add").click();
    await filterCardAssignee(editor, canonicalJson(accountActorId(reader.user.id)));
    await expect(observer.locator(".card-detail-modal")).toHaveCount(0);
    await expect(observer.locator(".kanban-column").filter({ hasText: "Done" }).getByText("Shared card")).toBeVisible();
    await owner.page.gotoTimelineRealm(realm);
    await reader.page.gotoTimelineRealm(realm);
    await owner.page.sendTimelineMessage(realm, "The shared board is ready");
    await expect(observer.locator(".chat-message").filter({ hasText: "The shared board is ready" })).toBeVisible({ timeout: 120_000 });
    await editor.goto(`/kanban/${realm}`);
    await expect(editor.getByText("Shared card", { exact: true })).toBeVisible({ timeout: 120_000 });
    await observer.reload();
    await expect(observer.locator(".chat-message").filter({ hasText: "The shared board is ready" })).toBeVisible({ timeout: 120_000 });
    expect(retiredRequests).toEqual([]);
  } finally {
    await Promise.allSettled([owner.page.close(), reader.page.close()]);
  }
});

test("retired View writes leave no database changes and paired devices can still share inbox state", async ({
  request,
}, testInfo) => {
  test.setTimeout(240_000);
  const alice = await createDpopUserSession(request, "realm-objects-owner");
  const other = await createDpopUserSession(request, "realm-objects-outsider");
  if (!alice || !other) throw new Error("real Station and Account Authority required");
  const aliceToken = await issueUserSession(request, alice.user);
  const realm = await createRealmApi(request, aliceToken, {
    title: "Realm object reads", ownerId: alice.user.id, mls_activated: false,
  });
  const actor = accountActorId(alice.user.id);
  await discoverRealmAuthorityRootRef(request, aliceToken, realm);
  const { envelope } = buildCapabilityGrantEnvelope({
    ownerId: alice.user.id, subjectId: other.user.id, realmId: realm, actions: ["ak.strand.move"],
  });
  const originalGrant = (envelope.payload as { grant: Record<string, unknown> }).grant;
  const oldId = `ak:view:${realm.slice("ak:realm:".length)}`;
  const oldKey = `ak.views.private.${oldId}`;
  const originalRows = await durableRows(realm, alice.principalControlRealmId, oldKey);
  expect(originalRows.private_keys).toBe(0);
  expect(originalRows.private_changes).toBe(0);
  const definition = {
    kind: "collection",
    query: { realm_ids: [realm] },
    collection: { item_object_kinds: ["strand"], item_order_by: [{ field: "created_at", direction: "asc" }], grouping: { mode: "none" } },
  };
  const oldRequests: [string, Record<string, unknown>][] = [
    ["ak.view.create", { object: definition }],
    ["ak.view.update", { view_id: oldId, patch: { title: "Test" } }],
    ["ak.view.reconcile", { view_id: oldId, definition }],
    ["ak.capability.grant", { grant: { ...originalGrant, resources: [{ kind: "view", realm_id: realm, view_id: oldId }] } }],
    ["ak.capability.grant", { grant: { ...originalGrant, constraints: [{ constraint_kind: "scope_limitation", effect: "allow", allowed_view_ids: [oldId] }] } }],
  ];
  const head = await readCommitStreamHeadApi(request, aliceToken, realm);
  expect(head).toBeDefined();
  const refusals: Array<{ kind: string; status: number; code: string | undefined }> = [];
  for (const [kind, payload] of oldRequests) {
    const event = signedEventEnvelope({ actorId: actor, realmId: realm, kind, payload });
    const refusal = await rawSubmitSignedEventApi(request, aliceToken, event);
    const code = wireErrCode(await refusal.json());
    const allowed = ["422:schema_violation", "400:param_invalid"];
    if (kind.startsWith("ak.view.")) allowed.push("501:unsupported_event_kind");
    expect(allowed, await refusal.text()).toContain(`${refusal.status()}:${code}`);
    refusals.push({ kind, status: refusal.status(), code });
    expect(await readCommitStreamHeadApi(request, aliceToken, realm)).toEqual(head);
  }

  const notificationId = typedId("notification");
  const inboxKey = `ak.notifications.inbox.${notificationId}`;
  const plaintext = {
    notification_id: notificationId, state: "archived",
    updated_hlc: "01970e589d21-0001-a13f9c2e", origin_device_id: alice.user.deviceId,
  };
  const accountUrl = (key: string) => `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent(key)}`;
  const setValue = (key: string, expected: number, value?: Record<string, unknown>) => ({
    set_event: { event: signedEventEnvelope({
      actorId: actor, realmId: alice.principalControlRealmId, kind: "ak.account_data.set",
      payload: { key, expected_server_revision: expected, ...(value ? { encrypted_payload: value } : { tombstone: true }) },
    }) },
  });
  const putValue = (key: string, value: Record<string, unknown>) => request.put(accountUrl(key), {
    headers: { ...authHeaders(aliceToken, "PUT", accountUrl(key)), "content-type": "application/json" },
    data: canonicalJson(setValue(key, 0, value)),
  });
  const refused = await putValue(oldKey, encryptedAccountDataValue(actor, oldKey, definition));
  expect(refused.status(), await refused.text()).toBe(400);
  expect(wireErrCode(await refused.json())).toBe("param_invalid");
  const finalRows = await durableRows(realm, alice.principalControlRealmId, oldKey);
  expect(finalRows).toEqual(originalRows);
  const receipt = testInfo.outputPath("retired-writes-database-counts.json");
  writeFileSync(receipt, JSON.stringify({ refusals, rejected_private_key_status: refused.status(), before: originalRows, after: finalRows }));
  await testInfo.attach("retired-writes-database-counts", { path: receipt, contentType: "application/json" });

  const sibling = await pairSiblingDeviceSession(request, alice);
  const siblingToken = await issueUserSession(request, sibling.user, { deviceId: sibling.user.deviceId });
  const cipher = encryptedAccountDataValue(actor, inboxKey, plaintext);
  const stored = await putValue(inboxKey, cipher);
  expect([200, 201], await stored.text()).toContain(stored.status());
  const inboxUrl = accountUrl(inboxKey);
  const readInbox = () => request.get(inboxUrl, { headers: authHeaders(siblingToken, "GET", inboxUrl) });
  const row = await readInbox();
  expect(row.status(), await row.text()).toBe(200);
  expect(await row.json()).toMatchObject({ revision: 1, content: cipher });
  const removed = await request.delete(inboxUrl, {
    headers: { ...authHeaders(aliceToken, "DELETE", inboxUrl), "content-type": "application/json" },
    data: canonicalJson(setValue(inboxKey, 1)),
  });
  expect(removed.status(), await removed.text()).toBe(200);
  const missing = await readInbox();
  expect(missing.status(), await missing.text()).toBe(404);
});

test("authorized document reads expose the accepted body only to the Realm member", async ({ request }) => {
  const alice = await createDpopUserSession(request, "document-owner");
  const other = await createDpopUserSession(request, "document-outsider");
  if (!alice || !other) throw new Error("real Station and Account Authority required");
  const aliceToken = await issueUserSession(request, alice.user);
  const otherToken = await issueUserSession(request, other.user);
  const realm = await createRealmApi(request, aliceToken, {
    title: "Document read", ownerId: alice.user.id, mls_activated: false,
  });
  const actor = accountActorId(alice.user.id);
  const createdAt = canonicalTimestamp();
  const document = signedEventEnvelope({
    actorId: actor, realmId: realm, kind: "ak.morph.create", createdAt,
    payload: { object: {
      schema: "ak.schema.morph.v1", realm_id: realm, morph_kind: "document", schema_refs: ["ak.schema.morph.v1"],
      facets: {},
      metadata: { title: "Shared document" }, fields: { body: "Document retained" },
      created_by: actor, created_at: createdAt,
    } },
  });
  await submitSignedEventApi(request, aliceToken, document);
  const docId = retypeEventDerivedId(String(document.event_id), "morph");
  const docUrl = `${colandBaseUrl()}/_arkret/self/realms/${realm}/morphs/${docId}`;
  const visible = await request.get(docUrl, { headers: authHeaders(aliceToken, "GET", docUrl) });
  expect(visible.status(), await visible.text()).toBe(200);
  expect(await visible.json()).toMatchObject({
    document: { morph_id: docId, body: "Document retained" }, versions: expect.any(Array),
    relations: [], comments: [],
  });
  const denied = await request.get(docUrl, { headers: authHeaders(otherToken, "GET", docUrl) });
  expect([403, 404]).toContain(denied.status());
  expect(await denied.text()).not.toContain("Document retained");
});
