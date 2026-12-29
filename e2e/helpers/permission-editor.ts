import { expect, type Page } from "@playwright/test";

export async function ensurePermissionEditorOpen(page: Page) {
  // Re-entering Security can retain the editor. Its toggle would close it.
  const editor = page.locator(".security-advanced-controls");
  if (!(await editor.isVisible())) {
    await page.locator(".advanced-access-toggle").click();
  }
  await expect(editor).toBeVisible();
}

export async function submitGrantInEditor(page: Page): Promise<string> {
  const grant = page.locator(".cap-grant-id-input :is(input,textarea)");
  const previous = await grant.inputValue();
  await page.locator(".cap-grant-submit-button").click();
  const status = page.locator(".realm-settings-content > .write-status");
  // A previous success message can survive navigation. The accepted Event
  // fills the complete new Grant ID into the revoke field.
  let accepted = "";
  await expect.poll(async () => {
    const value = await grant.inputValue();
    if (value === previous || !/^ak:grant:[A-Za-z0-9_-]{44}$/.test(value)) return false;
    const message = await status.innerText();
    if (!message.includes("Permission granted. Grant ID:") || message.includes("failed")) return false;
    accepted = value;
    return true;
  }, { timeout: 120_000, message: "this submission must yield a new Grant ID and success status" }).toBe(true);
  return accepted;
}
