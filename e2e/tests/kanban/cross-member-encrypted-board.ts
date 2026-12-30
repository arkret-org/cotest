import { exactEventResponse } from "../../helpers/exact-event-response";
import { optionalProbe } from "../../helpers/optional-probe";
import { observeCardSaveAction } from "../../helpers/action-evidence";
import { clickCardSave } from "../../helpers/card-save";
import { boardSwitcher, openNewBoard, addBoardList, fillCardNarrative, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import { decodeIngressEvents } from "../../helpers/event-ingress";
import { expect, test, type Page } from "../../helpers/arkret-test";
import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { type JointUserPage } from "../../helpers/users";


export async function selectBoard(page: Page, realm: string, board: string, title: string): Promise<void> {
  await boardSwitcher(page).click();
  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  await menu.getByRole("menuitem", { name: title, exact: true }).click();
  await expect.poll(() => decodeURIComponent(new URL(page.url()).pathname))
    .toBe(`/kanban/${realm}/board/${board}`);
  await expect(menu).toHaveCount(0);
}

// Build an encrypted board + one list + one card (title only) and return the
// board's ak:space: id so the invitee can deep-link straight to it. Mirrors the
// proven flow in kanban/end-to-end.spec.ts and mls-group.spec.ts.
export async function buildEncryptedBoardListCard(
  page: Page,
  realmId: string,
  boardTitle: string,
  listTitle: string,
  cardTitle: string,
  createCard = true,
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
  await openNewBoard(page, { timeout: remaining() });
  await page.locator(".board-create-dialog").getByRole("textbox").fill(boardTitle, { timeout: remaining() });
  await expect(page.locator(".create-board-space-button")).toBeEnabled({ timeout: remaining() });
  const previousBoardPath = decodeURIComponent(new URL(page.url()).pathname);
  // Keep activation on the button while the initial projection lays out the dialog.
  await expect(page.locator(".board-create-dialog").getByRole("textbox")).toHaveValue(boardTitle, { timeout: remaining() });
  await page.locator(".create-board-space-button").press("Enter", { timeout: remaining() });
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
export async function addEncryptedDescription(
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
  const terminal = exactEventResponse();
  const strandUpdate = page.waitForResponse(
    (candidate) => descriptionUpdate(candidate.request()) && terminal(candidate),
    { timeout: 120_000 },
  ).then(
    response => ({ response }),
    (error: unknown) => ({ error }),
  );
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
      const update = await Promise.race([
        strandUpdate,
        page.waitForTimeout(Math.min(10_000, responseDeadline - Date.now())),
      ]);
      if (update) {
        if ("error" in update) throw update.error;
        response = update.response;
        break;
      }

      const status =
        (
          await form.locator(".card-detail-edit-status").textContent({ timeout: 1_000 }).catch(optionalProbe(null))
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
export async function assertCardDecrypts(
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
// navigation. An absent prompt is fine. Fail if a visible prompt cannot be handled.
export async function dismissRecoveryNags(reader: JointUserPage): Promise<void> {
  const page = reader.page;
  // The "Set up your 24-word Recovery Key" modal (required before encryption) has
  // NO dismiss affordance — it must be COMPLETED (save the generated key + confirm
  // it back). An invitee hits it the moment they touch encrypted content.
  await reader.completeRecoveryKeySetupIfPrompted(500);
  for (const [dialogName, buttonName] of [
    ["Back up encrypted history", "Remind me later"],
    ["This device does not have the encryption key yet", "Dismiss"],
    ["Restore encryption keys", "Not now"],
  ] as const) {
    const btn = page.getByRole("dialog", { name: dialogName, exact: true })
      .getByRole("button", { name: buttonName, exact: true });
    if (await btn.isVisible({ timeout: 300 }).catch(optionalProbe(false))) {
      await btn.click({ timeout: 3_000 });
    }
  }
}

// Round-trip the routed board's visibly active menu item. Decrypted titles
// are presentation, and a fresh member may only have structural current data.
// A missing board option or a different selected board still fails the exact
// route check; neither requires exposing object ids in the visible title.
export async function readyReaderBoard(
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

export async function openReaderBoard(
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

export async function openTimelineDuringClaimCut(reader: JointUserPage, realmId: string): Promise<void> {
  await reader.page.goto(`/chat/${encodeURIComponent(realmId)}`, { waitUntil: "domcontentloaded" });
  await expect(reader.page.locator(".chat-panel")).toBeVisible({ timeout: 120_000 });
  await expect(reader.page.locator(".message-list")).toBeVisible({ timeout: 120_000 });
}
