import { expect, test } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { addBoardList, boardSwitcher, filterCardAssignee, openNewBoard, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import {
  accountActorId,
  authHeaders,
  canonicalJson,
  discoverRealmAuthorityRootRef,
  encryptedAccountDataValue,
  grantCapabilityEventApi,
  rawSubmitSignedEventApi,
  readCommitStreamHeadApi,
  retypeEventDerivedId,
  scanRealmStreamApi,
  signedEventEnvelope,
  submitSignedEventApi,
} from "../../helpers/coland-api";
import {
  createDpopUserSession,
  issueUserSession,
  openDpopUserPage,
  pairSiblingDeviceSession,
} from "../../helpers/users";

test("Realm board remains shared after an authorized move and a read-only member refresh", async ({ browser, request }) => {
  test.setTimeout(360_000);
  const owner = await openDpopUserPage(browser, request, "shared-board-owner");
  const reader = await openDpopUserPage(browser, request, "shared-board-reader");
  if (!owner || !reader) throw new Error("real Station and Account Authority required");
  const editor = owner.page.page;
  const observer = reader.page.page;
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
      const create = scan.events.find(event => event.kind === "ak.strand.create"
        && retypeEventDerivedId(String(event.event_id), "strand") === card);
      const initial = (create?.payload as { initial_placement: { rank: string; target_space_id: string } }).initial_placement;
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
  } finally {
    await Promise.allSettled([owner.page.close(), reader.page.close()]);
  }
});

test("paired devices share encrypted notification inbox state", async ({ request }) => {
  test.setTimeout(240_000);
  const alice = await createDpopUserSession(request, "inbox-owner");
  if (!alice) throw new Error("real Station and Account Authority required");
  const aliceToken = await issueUserSession(request, alice.user);
  const actor = accountActorId(alice.user.id);
  // Registered positive key from notification-inbox-account-data-fixture.json.
  const notificationId = "ak:notification_projection:ARb9hm0FB-v02RhQsGoivvsiaqDpxXbN1LK_Z7FZ1Kya";
  const inboxKey = `ak.notifications.inbox.${notificationId}`;
  const plaintext = {
    notification_id: notificationId, state: "archived",
    updated_hlc: "01970e589d21-0001-a13f9c2e", origin_device_id: alice.user.deviceId,
  };
  const inboxUrl = `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent(inboxKey)}`;
  const privateSubmit = `${colandBaseUrl()}/_arkret/self/actor-private-events`;
  const setValue = (expected: number, value?: Record<string, unknown>) => signedEventEnvelope({
    actorId: actor, realmId: alice.principalControlRealmId, kind: "ak.account_data.set",
    payload: { key: inboxKey, expected_server_revision: String(expected), ...(value ? { encrypted_payload: value } : { tombstone: true }) },
  });
  const sibling = await pairSiblingDeviceSession(request, alice);
  const siblingToken = await issueUserSession(request, sibling.user, { deviceId: sibling.user.deviceId });
  const cipher = encryptedAccountDataValue(actor, inboxKey, plaintext);
  const stored = await request.post(privateSubmit, {
    headers: { ...authHeaders(aliceToken, "POST", privateSubmit), "content-type": "application/json" },
    data: canonicalJson(setValue(0, cipher)),
  });
  expect(stored.status(), await stored.text()).toBe(200);
  const readInbox = () => request.get(inboxUrl, { headers: authHeaders(siblingToken, "GET", inboxUrl) });
  const row = await readInbox();
  expect(row.status(), await row.text()).toBe(200);
  expect(await row.json()).toMatchObject({ revision: "1", content: cipher });
  const removed = await request.post(privateSubmit, {
    headers: { ...authHeaders(aliceToken, "POST", privateSubmit), "content-type": "application/json" },
    data: canonicalJson(setValue(1)),
  });
  expect(removed.status(), await removed.text()).toBe(200);
  const missing = await readInbox();
  expect(missing.status(), await missing.text()).toBe(404);
});
