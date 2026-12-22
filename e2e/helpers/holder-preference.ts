import { expect, type Page } from "@playwright/test";
import { selectProductOptionByLabel, selectProductOptionByReference } from "./product-select";
import type { DpopUserSession } from "./users";

// Keep the measured page on its original transport. A sibling tab uses the
// holder's real, recovery-covered Account Data key and signs the preference.
export async function prepareHolderPreference(
  measured: Page, accountId: DpopUserSession["accountId"], realmId: string,
) {
  const settings = await measured.context().newPage();
  const key = "ak.push_rules";
  try {
    await settings.goto("/notifications/settings", { waitUntil: "domcontentloaded" });
    await expect(settings.locator(".settings-page")).toBeVisible({ timeout: 90_000 });
    await selectProductOptionByReference(settings.locator(".realm-override-realm-select"), realmId);
    await selectProductOptionByLabel(settings.locator(".realm-override-level-select"), "Muted");
    const add = settings.locator(".realm-override-add");
    await expect(add).toBeEnabled();
    await measured.bringToFront();
    return {
      key,
      close: () => settings.close(),
      async save() {
        const [response] = await Promise.all([
          settings.waitForResponse(candidate => {
            const request = candidate.request();
            if (request.method() !== "POST" ||
                new URL(candidate.url()).pathname !== "/_arkret/self/actor-private-events") return false;
            const event = request.postDataJSON();
            return event?.kind === "ak.account_data.set" && event.payload?.key === key;
          }, { timeout: 30_000 }),
          add.click(),
        ]);
        expect(response.status(), "the holder's encrypted preference must be accepted").toBe(200);
        const event = response.request().postDataJSON();
        expect(event.actor_id).toEqual({ kind: "account", account_id: accountId });
        expect(event.payload.expected_server_revision).toBe("0");
        expect(event.payload.encrypted_payload?.key_ref).toMatch(/^sha256:[0-9a-f]{64}$/);
        const receipt = await response.json();
        expect(receipt).toMatchObject({
          event_kind: "ak.account_data.set", accepted_event_id: event.event_id, revision: "1",
        });
        await expect(settings.locator(".settings-muted-realm-row").filter({
          has: settings.getByText(realmId, { exact: true }),
        })).toBeVisible();
        return Number(receipt.revision);
      },
    };
  } catch (error) {
    await settings.close();
    throw error;
  }
}
