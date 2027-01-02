import type { Page, Request, Response } from "@playwright/test";
import { clickEnabledButton } from "./button-activation.ts";
import { exactEventResponse } from "./exact-event-response.ts";

export function boardTimeLeft(deadline: number): number {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new Error("The original Board creation deadline expired");
  return remaining;
}

export async function submitBoardOnce(
  page: Page, title: string, deadline: number, matchesBoard: (request: Request) => boolean,
): Promise<Response> {
  const terminal = exactEventResponse();
  let submitted = false;
  const observe = (request: Request) => {
    if (matchesBoard(request)) submitted = true;
  };
  const acceptance = page.waitForResponse(response =>
    matchesBoard(response.request()) && terminal(response), { timeout: boardTimeLeft(deadline) });
  void acceptance.catch(() => {});
  page.on("request", observe);
  try {
    await clickEnabledButton(page.locator(".board-create-dialog"), ".create-board-space-button", {
      action: "create board", owner: "board dialog", timeout: boardTimeLeft(deadline),
      draft: { selector: ".new-board-title-input :is(input,textarea)", value: title },
    });
    // Only resume an explicitly blocked local draft. The client owns retries
    // from the moment the first submission leaves the browser.
    while (!submitted && Date.now() < deadline) {
      await Promise.race([acceptance, page.waitForTimeout(Math.min(500, deadline - Date.now()))]);
      if (!submitted) await retryPendingBoard(page, title, deadline, () => !submitted);
    }
    return await acceptance;
  } finally {
    page.off("request", observe);
  }
}

// Only this exact pending Board has an existing operation to resume. Other
// failures (including a Station refusal) must never cause another submission.
export async function retryPendingBoard(
  page: Page, title: string, deadline: number, stillPending: () => boolean,
): Promise<void> {
  const panel = page.locator(".board-empty-state").filter({
    has: page.getByRole("heading", { name: title, exact: true }),
  }).filter({
    has: page.locator(".muted").filter({ hasText: "MLS state is not converged yet: encryption transition" }),
  });
  const retry = panel.getByRole("button", { name: "Retry creation", exact: true });
  if (!await retry.isVisible() || Date.now() >= deadline || !stillPending()) return;
  // The application may submit while Playwright waits for actionability.
  // Recheck ownership immediately before delivering the trusted click.
  try {
    await retry.click({ trial: true, timeout: Math.min(1_000, boardTimeLeft(deadline)) });
  } catch (error) {
    if (!stillPending() && error instanceof Error && error.name === "TimeoutError") return;
    throw error;
  }
  const remaining = deadline - Date.now();
  if (remaining > 0 && stillPending()) await retry.click({ timeout: remaining });
}
