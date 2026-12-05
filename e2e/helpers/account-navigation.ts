import { expect, type Page } from "@playwright/test";

export async function openManageAccounts(page: Page) {
  const manager = page.getByRole("dialog", { name: "Manage accounts", exact: true });
  if (await manager.isVisible()) return manager;
  const manage = page.getByRole("button", { name: "Manage accounts", exact: true });
  if (!await manage.isVisible()) {
    const switchAccounts = page.getByRole("button", { name: "Switch accounts", exact: true });
    if (!await switchAccounts.isVisible()) await page.locator(".rail-account").click();
    await switchAccounts.click();
  }
  await manage.click();
  await expect(manager).toBeVisible();
  return manager;
}
