import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { decodeIngressEvents, eventIsInRealm } from "../../helpers/event-ingress";
// Realm profile editing through the Inkson administration surface.
// Contract: e2e/scenarios/spaces/realm-profile.md
// Spec: models/realm-and-space.md, models/event-and-patch.md

import { expect, test } from "../../helpers/arkret-test";
import {
  assertJointStackNotRequired,
  openDpopUserPage,
} from "../../helpers/users";

test("@fully-implemented Realm owner changes title and summary, then explicitly unsets summary", async ({
  browser,
  request,
}) => {
  test.setTimeout(300_000);
  const stamp = Date.now();
  const flow = await openDpopUserPage(
    browser,
    request,
    `realm-profile-${stamp}`,
  );
  if (!flow) {
    assertJointStackNotRequired("Realm profile settings DPoP login");
    test.skip(true, "coauth DPoP session-grant login is unavailable");
    return;
  }

  const { page } = flow;
  const title = `Realm Profile ${stamp}`;
  const updatedTitle = `${title} Updated`;
  const summary = `Joint E2E metadata ${stamp}`;

  try {
    const realmId = await page.createRealm({
      title,
      discoverability: "listed",
      joinRule: "invite",
    });
    await page.gotoRealmAdminSection(realmId, "profile");
    const profile = page.page.locator(".realm-settings .workflow-form").filter({
      has: page.page.getByRole("textbox", { name: "Title", exact: true }),
    });
    await expect(profile).toBeVisible({ timeout: 60_000 });
    await profile.locator(".realm-name-input input, .realm-name-input textarea").fill(updatedTitle);
    await profile.locator(".realm-summary-input").locator("input, textarea").fill(summary);

    const saveProfile = async () => {
      const pending = page.page.waitForResponse(response =>
        new URL(response.url()).pathname === "/_arkret/self/events" &&
        response.request().method() === "POST" &&
        decodeIngressEvents(response.request().postData()).some(event =>
          event.kind === "ak.realm.profile" && eventIsInRealm(event, realmId)),
      { timeout: 90_000 });
      await profile.locator(".update-metadata-button").click();
      const response = await pending;
      expect(response.status()).toBe(200);
      const events = decodeIngressEvents(response.request().postData())
        .filter(event => event.kind === "ak.realm.profile");
      expect(events).toHaveLength(1);
      const event = events[0]!;
      const outcome = await response.json();
      assertAuthoritySubmitOutcome(outcome, event, "Realm profile replacement");
      expect(outcome.commit.commit_id).toEqual(expect.any(String));
      return { payload: event.payload!, commitId: outcome.commit.commit_id as string };
    };
    const written = await saveProfile();
    expect(written.payload.expected_commit_id).toEqual(expect.any(String));
    expect(written.payload.profile).toMatchObject({ title: updatedTitle, summary });
    await expect(page.page.locator(".realm-settings .write-status")).toContainText(
      /profile updated/i,
      { timeout: 60_000 },
    );

    await page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(profile).toBeVisible({ timeout: 60_000 });
    await expect(profile.locator(".realm-name-input input, .realm-name-input textarea")).toHaveValue(
      updatedTitle,
    );
    await expect(profile.locator(".realm-summary-input").locator("input, textarea")).toHaveValue(
      summary,
    );

    // The cached profile can appear before the current projection is ready.
    // Edit the accepted revision and check the control before submitting it.
    await expect(profile.locator(".update-metadata-button")).toBeEnabled({ timeout: 90_000 });
    const summaryInput = profile.locator(".realm-summary-input").locator("input, textarea");
    await expect(summaryInput).toHaveValue(summary);
    await summaryInput.clear();
    await expect(summaryInput).toHaveValue("");
    const cleared = await saveProfile();
    expect(cleared.payload.expected_commit_id === written.commitId,
      "clearing summary replaces the accepted profile revision").toBe(true);
    const clearedProfile = cleared.payload.profile;
    expect(clearedProfile).toHaveProperty("title", updatedTitle);
    expect(clearedProfile).not.toHaveProperty("summary");
    await page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(profile).toBeVisible({ timeout: 60_000 });
    await expect(profile.locator(".realm-name-input input, .realm-name-input textarea")).toHaveValue(
      updatedTitle,
    );
    await expect(profile.locator(".realm-summary-input").locator("input, textarea")).toHaveValue("");
  } finally {
    await page.close();
  }
});
