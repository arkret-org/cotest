// Account profile editing through the Inkson settings surface.
// Contract: e2e/scenarios/identity/account-profile-ui.md
// Spec: models/profile.md, interfaces/http-api.md

import { writeFileSync } from "node:fs";

import { expect, test } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { openRegisteredUserPage } from "../../helpers/users";

const ONE_PIXEL_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);

test("@fully-implemented account owner uploads, cold-loads and clears the canonical profile avatar through Settings", async ({ browser, request }, testInfo) => {
  test.setTimeout(480_000);
  const { page } = await openRegisteredUserPage(browser, request, `account-profile-ui-${Date.now()}`);
  const profileUrl = `${colandBaseUrl()}/_arkret/self/events`;
  const viewerBaseUrl = colandBaseUrl();
  const profileWrite = () => page.page.waitForResponse(response =>
    response.url() === profileUrl && response.request().method() === "POST"
      && /^ak\.actor_profile\.(?:create|update)$/.test(response.request().postDataJSON()?.event?.kind), { timeout: 90_000 });
  const coldViewer = async () => {
    const viewer = page.page.waitForResponse(response =>
      response.url() === `${viewerBaseUrl}/_arkret/self/account/viewer` && response.request().method() === "GET" && response.status() === 200,
      { timeout: 90_000 });
    await page.page.reload({ waitUntil: "domcontentloaded" });
    // Observe the product's authenticated read, including its real refresh chain.
    return (await (await viewer).json()).profile;
  };
  try {
    await page.gotoSettings();
    await expect(page.page.locator(".settings-avatar-card")).toBeVisible({ timeout: 60_000 });
    const displayName = `Profile ${Date.now()}`;
    const biography = `Bio ${Date.now()}`;
    await page.page.locator(".settings-avatar-card").getByLabel("Display name", { exact: true }).fill(displayName);
    await page.page.locator(".settings-avatar-card").getByLabel("Bio", { exact: true }).fill(biography);
    const savedTextProfile = profileWrite();
    await page.page.locator(".settings-profile-fields").getByRole("button", { name: "Save profile", exact: true }).click();
    const savedText = await savedTextProfile;
    expect(savedText.status()).toBe(200);
    expect(savedText.request().postData() ?? "").toMatch(/ak\.actor_profile\.(?:create|update)/);
    await expect(page.page.locator(".settings-profile-fields .write-status")).toContainText(/saved|已保存/i);

    const avatarPath = testInfo.outputPath("avatar.png");
    writeFileSync(avatarPath, ONE_PIXEL_PNG);
    const fileChooser = page.page.waitForEvent("filechooser");
    await page.page.locator(".settings-avatar-card").getByRole("button", { name: "Upload new avatar", exact: true }).click();
    await (await fileChooser).setFiles(avatarPath);
    await expect(page.page.getByRole("dialog", { name: "Edit avatar", exact: true }).getByRole("button", { name: "Upload cropped avatar", exact: true })).toBeVisible({ timeout: 30_000 });
    const publishedProfile = profileWrite();
    await page.page.getByRole("dialog", { name: "Edit avatar", exact: true }).getByRole("button", { name: "Upload cropped avatar", exact: true }).click();
    const published = await publishedProfile;
    expect(published.status()).toBe(200);
    expect(published.request().postData() ?? "").toContain("ak.actor_profile.update");
    const preview = page.page.locator(".settings-avatar-card .settings-avatar-preview img");
    await expect(preview).toBeVisible({ timeout: 60_000 });
    await expect.poll(() => preview.evaluate((image: HTMLImageElement) =>
      image.complete && image.naturalWidth > 0 && image.naturalHeight > 0), { timeout: 60_000 }).toBe(true);

    const restoredProfile = await coldViewer();
    expect(restoredProfile.display_name).toBe(displayName);
    expect(restoredProfile.profile_fields?.biography).toBe(biography);
    const avatarBlobRef = restoredProfile.avatar_blob_ref;
    expect(avatarBlobRef).toMatch(/^ak:blob:[A-Za-z0-9_-]{44}$/);
    const restoredAvatar = page.page.locator(".settings-avatar-card .settings-avatar-preview").locator("img");
    await expect(restoredAvatar).toBeVisible({ timeout: 90_000 });
    await restoredAvatar.scrollIntoViewIfNeeded();
    await expect.poll(() => restoredAvatar.evaluate((image: HTMLImageElement) =>
      image.complete && image.naturalWidth > 0), { timeout: 60_000 }).toBe(true);
    await expect(page.page.locator(".settings-avatar-card .settings-avatar-preview").locator(".resource-error")).toHaveCount(0);

    const clearedProfile = profileWrite();
    await page.page.locator(".settings-avatar-card").getByRole("button", { name: "Remove avatar", exact: true }).click();
    const cleared = await clearedProfile;
    expect(cleared.status()).toBe(200);
    expect(cleared.request().postData() ?? "").toContain("ak.actor_profile.update");
    expect(cleared.request().postData() ?? "").not.toContain(avatarBlobRef);
    // Let the UI finish its accepted write and local tombstone before navigation.
    await expect(page.page.locator(".settings-avatar-card").getByRole("button", { name: "Remove avatar", exact: true })).toHaveCount(0);
    const emptyProfile = await coldViewer();
    expect(emptyProfile.avatar_blob_ref ?? "").toBe("");
    await expect(page.page.locator(".settings-avatar-card")).toBeVisible({ timeout: 60_000 });
    await expect(page.page.locator(".settings-avatar-card").getByLabel("Display name", { exact: true })).toHaveValue(displayName);
    await expect(page.page.locator(".settings-avatar-card").getByLabel("Bio", { exact: true })).toHaveValue(biography);
    await expect(page.page.locator(".settings-avatar-card").getByRole("button", { name: "Remove avatar", exact: true })).toHaveCount(0);
  } finally { await page.close(); }
});
