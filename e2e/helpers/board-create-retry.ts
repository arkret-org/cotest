import type { Page } from "@playwright/test";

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
  if (!await retry.isVisible()) return;
  const remaining = deadline - Date.now();
  if (remaining > 0 && stillPending()) await retry.click({ timeout: remaining });
}
