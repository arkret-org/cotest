import { expect, type Page } from "@playwright/test";

export async function openDirectChatNotification(page: Page, realmId: string, chatId: string) {
  const chatList = page.locator(".private-chat-list");
  if (!await chatList.isVisible()) {
    await page.locator(".rail-private-chats:visible").click();
  }
  const activity = chatList.locator(".private-chat-row.is-active + .notice-activity");
  await expect(activity).toHaveCount(1, { timeout: 90_000 });
  const source = activity.locator(".navigation-notice .notice-source");
  if (!await source.first().isVisible()) {
    await activity.locator(".notice-activity-toggle").click();
  }
  await expect(source).toHaveCount(1, { timeout: 90_000 });
  await source.click();
  await expect.poll(() => new URL(page.url()).pathname.split("/").map(decodeURIComponent))
    .toEqual(["", "direct", realmId, chatId]);
  await expect(page.locator(".direct-structure").getByRole("combobox", { name: "Chat", exact: true })).toHaveValue(chatId);
  await expect(page.locator(".direct-structure").getByRole("combobox", { name: "Chat", exact: true })
    .locator(`option[value=${JSON.stringify(chatId)}]`)).not.toContainText("unread", { timeout: 90_000 });
}
