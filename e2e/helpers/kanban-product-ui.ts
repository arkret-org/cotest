import { clickEnabledButton } from "./button-activation";
import { exactEventResponse } from "./exact-event-response";
import { retryPendingBoard } from "./board-create-retry";
import { expect, type Locator, type Page, type Request, type Response } from "@playwright/test";
import { assertAuthoritySubmitOutcome, sdkEventDerivedIds, wireErrCode } from "./coland-api";
import type { CommitStreamHead } from "./generated/spec-wire-objects";
import { eventIsInRealm, decodeIngressEvents, decodeEventIngressBody, ingressEvents } from "./event-ingress";

export function newBoardTrigger(page: Page): Locator {
  return page.locator(".realm-row-actions-panel:visible").getByRole("button", { name: "New Board", exact: true });
}

export async function openBoardOptions(page: Page, options?: { timeout?: number }): Promise<void> {
  if (await page.locator(".realm-row-actions-panel:visible").isVisible()) return;
  const segments = new URL(page.url()).pathname.split("/").filter(Boolean).map(decodeURIComponent);
  const realm = segments[1];
  if (!realm?.startsWith("ak:realm:")) throw new Error("Board actions need the route's canonical Realm");
  const link = page.locator("a").filter({ has: page.locator(".realm-sidebar-name") })
    .and(page.locator(`a[href="/realms/${realm}"]`));
  const row = page.locator(".shell.app").last().locator(".sidebar-row").filter({ has: link });
  await row.hover(options);
  await row.getByRole("button", { name: "Realm actions", exact: true }).click(options);
}

export async function openNewBoard(page: Page, options?: { timeout?: number }): Promise<void> {
  await openBoardOptions(page, options);
  await newBoardTrigger(page).click(options);
}

export async function openBoardManagementActions(page: Page, title: string): Promise<void> {
  const realm = new URL(page.url()).pathname.split("/").filter(Boolean).map(decodeURIComponent)[1];
  if (!realm?.startsWith("ak:realm:")) throw new Error("Board management needs a canonical Realm route");
  await page.goto(`/realms/${encodeURIComponent(realm)}/settings/boards`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".board-management-panel")).toBeVisible({ timeout: 90_000 });
  const row = page.locator(".board-order-row").filter({ has: page.getByText(title, { exact: true }) });
  await row.getByRole("button", { name: "Board actions", exact: true }).click();
}

export async function openArchivedBoardItems(page: Page, title: string): Promise<void> {
  await openBoardManagementActions(page, title);
  await page.getByRole("menuitem", { name: "Archived items", exact: true }).click();
  await expect(page.locator(".board-archive-drawer")).toBeVisible();
}

export async function acceptBoardLifecycle(page: Page, kind: "ak.strand.archive" | "ak.strand.restore", activate: () => Promise<void>, strandId?: string) {
  const eventOf = (response: Response) => {
    const request = response.request();
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return undefined;
    return ingressEvents(decodeEventIngressBody(request.postDataJSON())).find(event =>
      event.kind === kind && (strandId === undefined || event.payload?.strand_id === strandId));
  };
  const accepted = page.waitForResponse(async response => {
    if (!eventOf(response)) return false;
    if (response.status() === 503 && wireErrCode(await response.json()) === "temporarily_unavailable") return false;
    return true;
  }, { timeout: 120_000 });
  void accepted.catch(() => {});
  await activate();
  const response = await accepted;
  expect(response.ok(), "the lifecycle original must be accepted before destroying its runtime").toBe(true);
  const event = eventOf(response)!;
  expect(typeof event.payload?.strand_id).toBe("string");
  expect(typeof event.payload?.expected_commit_id).toBe("string");
  const outcome = await response.json();
  assertAuthoritySubmitOutcome(outcome, event, kind);
  return { event, commit: outcome.commit as CommitStreamHead };
}

export function boardSwitcher(page: Page): Locator {
  return page.getByRole("button", { name: "Switch board or chat", exact: true });
}

/** Open the actual member tab for the selected card. */
export async function openCardMembers(detail: Locator): Promise<void> {
  const sidebar = detail.locator(".card-detail-sidebar");
  await expect(sidebar).toBeAttached({ timeout: 120_000 });
  if (!await sidebar.isVisible()) {
    await detail.getByRole("button", { name: "Show details", exact: true }).click();
  }
  const members = sidebar.getByRole("tab", { name: /^Members \(\d+\)$/ });
  if (await members.getAttribute("aria-selected") !== "true") await members.click();
  await expect(members).toHaveAttribute("aria-selected", "true");
}

/** Observe the bound empty-title validation before preparing the original intent. */
export async function prepareBoardTitle(page: Page, title: string, timeout = 120_000): Promise<void> {
  const draft = page.locator(".board-create-dialog").getByRole("textbox");
  await expect(async () => {
    await draft.fill("", { timeout: 3_000 });
    await page.locator(".create-board-space-button").click({ timeout: 3_000 });
    await expect(page.locator(".board-sync-status").getByRole("button")).toHaveAttribute("aria-label", "board title is required", { timeout: 1_000 });
  }).toPass({ timeout, intervals: [250, 500, 1_000] });
  await draft.fill(title, { timeout });
  await expect(draft).toHaveValue(title, { timeout });
}

export async function createAcceptedBoard(page: Page, realmId: string, title: string, timeout = 120_000) {
  await page.bringToFront();
  await openNewBoard(page, { timeout: 120_000 });
  await expect(page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
  await prepareBoardTitle(page, title);
  const terminal = exactEventResponse();
  let submitted = false;
  const deadline = Date.now() + timeout;
  const boardEvent = (outgoing: Request) => {
    if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
    return decodeIngressEvents(outgoing.postData()).find(event =>
      event.kind === "ak.space.create" && eventIsInRealm(event, realmId)
      && (event.payload?.object as Record<string, unknown> | undefined)?.kind === "board");
  };
  const observe = (request: Request) => {
    if (boardEvent(request)) submitted = true;
  };
  const acceptance = page.waitForResponse(response =>
    !!boardEvent(response.request()) && terminal(response), { timeout });
  void acceptance.catch(() => {});
  page.on("request", observe);
  try {
    await clickEnabledButton(page.locator(".board-create-dialog"), ".create-board-space-button", {
      action: "create board", owner: "board dialog", timeout,
      draft: { selector: ".new-board-title-input :is(input,textarea)", value: title },
    });
    // Only resume an explicitly blocked local draft. The client owns retries
    // from the moment the first submission leaves the browser.
    while (!submitted && Date.now() < deadline) {
      await Promise.race([acceptance, page.waitForTimeout(Math.min(500, deadline - Date.now()))]);
      if (!submitted) await retryPendingBoard(page, title, deadline, () => !submitted);
    }
    const response = await acceptance;
    expect(response.ok(), "the new Board must have an actual accepted response").toBe(true);
    const event = boardEvent(response.request())!;
    assertAuthoritySubmitOutcome(await response.json(), event, "Board create");
    const id = sdkEventDerivedIds(event).object_id;
    if (!id?.startsWith("ak:space:")) throw new Error("accepted Board has no derived Space id");
    await expect(page).toHaveURL(url => decodeURIComponent(url.pathname) === `/kanban/${realmId}/board/${id}`,
      { timeout: Math.max(1, deadline - Date.now()) });
  } finally {
    page.off("request", observe);
  }
}

/** Submit the retained local Card draft until its ordinary queue handoff. */
export async function submitBoardCardDraft(column: Locator, title: string): Promise<void> {
  await column.page().bringToFront();
  const input = column.locator(".new-card-title-input");
  await expect(async () => {
    if (!await input.isVisible()) await column.locator(".add-card-button").click({ timeout: 3_000 });
    await input.fill(title, { timeout: 3_000 });
    await expect(input).toHaveValue(title, { timeout: 1_000 });
  }).toPass({ timeout: 30_000, intervals: [250, 500, 1_000] });
  let activated = false;
  await expect(async () => {
    const value = await input.inputValue();
    if (value === "") {
      expect(activated, "the Card draft clears after its original queue handoff").toBe(true);
      return;
    }
    expect(value, "retain the exact Card draft until enqueueing").toBe(title);
    await column.locator(".save-card-button").click({ timeout: 3_000 });
    activated = true;
    await expect(input).toHaveValue("", { timeout: 1_000 });
  }).toPass({ timeout: 30_000, intervals: [250, 500, 1_000] });
}

export { filterCardAssignee } from "./kanban-assignee-filter";

export async function fillCardNarrative(
  page: Page,
  name: "Description" | "Synthesis",
  value: string,
): Promise<void> {
  const form = page.locator(".card-detail-edit-form");
  const editor = form.getByRole("textbox", { name, exact: true });
  await page.bringToFront();
  await expect(editor).toBeVisible({ timeout: 45_000 });
  await editor.click();
  await editor.fill(value);
  await expect(form.locator(".card-rich-editor-preview")).toHaveText(value);
  await expect(form.locator(".card-detail-save-button")).toBeEnabled({ timeout: 45_000 });
}

/** Author one List through the accepted Board's ordinary product composer. */
export async function addBoardList(page: Page, title: string): Promise<Locator> {
  await expect(page).toHaveURL(url => /^\/kanban\/ak:realm:[^/]+\/board\/ak:space:[^/]+$/
    .test(decodeURIComponent(url.pathname)), { timeout: 120_000 });
  const [, , realmId, , boardId] = decodeURIComponent(new URL(page.url()).pathname).split("/");
  const composer = page.locator(".board-list-compose");
  const trigger = page.locator(".board-toolbar-add-list .sapid-popover-trigger");
  if (await trigger.getAttribute("aria-expanded") !== "true") {
    try {
      await trigger.click();
    } catch (error) {
      // Collect fixed categories only. Never retain the DOM, labels, drafts or pointer coordinates.
      try {
        const hit = await trigger.evaluateAll(elements => {
          const first = elements[0];
          const box = first?.getBoundingClientRect();
          const top = box && document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
          return {
            singleTrigger: elements.length === 1,
            firstList: Boolean(document.querySelector(".board-first-list")),
            triggerHasArea: Boolean(box && box.width > 0 && box.height > 0),
            triggerInert: Boolean(first?.closest("[inert]")),
            triggerDisabled: Boolean(first?.matches(':disabled, [aria-disabled="true"]')),
            centerInViewport: Boolean(top),
            centerHitsTrigger: Boolean(top && first?.contains(top)),
            centerHitsDialog: Boolean(top?.closest('[role="dialog"], dialog')),
            centerHitsMenu: Boolean(top?.closest('.board-toolbar-popover, .realm-row-actions-panel, [role="menu"]')),
          };
        });
        const visible = (name: string) => page.getByRole("dialog", { name, exact: true }).isVisible();
        const setup = await visible("Set up your recovery key");
        const backup = await visible("Back up encrypted history");
        const restore = await visible("Restore encryption keys");
        console.warn("[board-list-trigger]", JSON.stringify({ ...hit, setup, backup, restore }));
      } catch {
        console.warn("[board-list-trigger] observation unavailable");
      }
      throw error;
    }
  }
  const input = composer.getByRole("textbox");
  const submit = composer.locator(".add-column-button");
  await expect(composer).toBeVisible();
  await expect(submit).toBeEnabled({ timeout: 120_000 });
  await input.fill(title);
  await expect(input).toHaveValue(title);
  await expect(composer.locator(".input-empty-prompt")).toHaveCount(0);
  const listEvent = (response: Response) => {
    const request = response.request();
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return undefined;
    return ingressEvents(decodeEventIngressBody(request.postDataJSON())).find(event =>
      event.kind === "ak.space.create" && eventIsInRealm(event, realmId)
      && (event.payload?.object as Record<string, unknown> | undefined)?.kind === "list");
  };
  let frozenSubmission: string | undefined;
  const acceptance = page.waitForResponse(async response => {
    const event = listEvent(response);
    if (!event) return false;
    const object = event.payload?.object as Record<string, unknown>;
    expect(object.parent_space_id === boardId, "the new List must belong to the selected accepted Board").toBe(true);
    const body = response.request().postData()!;
    if (frozenSubmission === undefined) frozenSubmission = body;
    expect(body === frozenSubmission, "List retry retains its original signed submission").toBe(true);
    if (response.status() === 503) {
      const problem = await response.json().catch(() => undefined);
      if (wireErrCode(problem) === "temporarily_unavailable") return false;
    }
    return true;
  }, { timeout: 120_000 });
  void acceptance.catch(() => {});
  let activated = false;
  await expect(async () => {
    if (activated && !(await composer.isVisible())) return;
    const value = await input.inputValue({ timeout: 3_000 });
    if (value === "") {
      expect(activated, "the List draft clears only after the ordinary submission handoff").toBe(true);
      return;
    }
    expect(value, "retain the exact List intent until enqueueing its original").toBe(title);
    await expect(submit).toBeEnabled({ timeout: 3_000 });
    await submit.click({ timeout: 3_000 });
    activated = true;
    await expect(composer).toBeHidden({ timeout: 1_000 });
  }).toPass({ timeout: 90_000, intervals: [250, 500, 1_000] });
  const response = await acceptance;
  const event = listEvent(response)!;
  expect(response.ok(), "the new List must have an actual accepted response").toBe(true);
  assertAuthoritySubmitOutcome(await response.json(), event, "Board List create");
  const listId = sdkEventDerivedIds(event).object_id;
  expect(listId?.startsWith("ak:space:"), "the accepted List supplies its derived Space id").toBe(true);
  const column = page.locator(".kanban-column").filter({
    has: page.getByRole("button", { name: `${title} (${listId})`, exact: true }),
  });
  await expect(column).toHaveCount(1, { timeout: 120_000 });
  await expect(column).toBeVisible();
  return column;
}
