import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "@playwright/test";
import { matchesRealmChatRoute, pushAppRoute } from "../helpers/navigation.ts";

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });
const realmId = "ak:realm:AffVDA0IfWsC0M6uYkCG_aspV5CY-GQiJ8cdiDZBOTBP";
const strandId = realmId.replace("ak:realm:", "ak:strand:");
const origin = "http://navigation.cotest.test";

async function navigationPage() {
  const page = await browser.newPage();
  await page.route(`${origin}/**`, (route) => route.fulfill({ contentType: "text/html", body: "navigation fixture" }));
  return page;
}

test("real browser navigation and router history preserve the same exact Realm", async () => {
  const page = await navigationPage();
  try {
    await page.goto(`${origin}/chat/${encodeURIComponent(realmId)}`);
    const encoded = new URL(page.url());
    assert.notEqual(encoded.pathname, `/chat/${realmId}`, "the old unencoded comparison rejects this valid navigation");
    assert.equal(matchesRealmChatRoute(encoded, realmId), true);
    assert.equal(matchesRealmChatRoute(encoded, realmId, strandId), false);
    await page.goto(`${origin}/chat/${encodeURIComponent(realmId)}/${encodeURIComponent(strandId)}`);
    assert.equal(matchesRealmChatRoute(new URL(page.url()), realmId, strandId), true);
    assert.equal(matchesRealmChatRoute(new URL(page.url()), realmId, strandId.replace(/P$/, "Q")), false);
    assert.equal(matchesRealmChatRoute(new URL(page.url()), realmId), true);
    await page.evaluate((id) => history.replaceState(null, "", `/chat/${id}`), realmId);
    assert.equal(matchesRealmChatRoute(new URL(page.url()), realmId), true);
  } finally { await page.close(); }
});

test("real browser paths cannot substitute another Realm, route or path boundary", async () => {
  const page = await navigationPage();
  try {
    const paths = [
      `/chat/${encodeURIComponent(`${realmId}-other`)}`,
      `/chat/${encodeURIComponent(encodeURIComponent(realmId))}`,
      `/chat/${encodeURIComponent(realmId)}/extra`,
      `/chat/${realmId}/${strandId}/extra`,
      `/chat/${realmId}/${strandId}%2Fextra`,
      `/kanban/${encodeURIComponent(realmId)}`,
      `/chat%2F${encodeURIComponent(realmId)}`,
      "/chat/%",
    ];
    for (const path of paths) {
      await page.goto(`${origin}${path}`);
      assert.equal(matchesRealmChatRoute(new URL(page.url()), realmId), false, path);
    }
  } finally { await page.close(); }
});

test("in-app routing notifies the mounted shell once without replaying previous paths", async () => {
  const page = await navigationPage();
  try {
    await page.goto(`${origin}/home`);
    await page.evaluate(() => {
      window.routes = [];
      window.addEventListener("popstate", () => window.routes.push(location.pathname + location.search));
    });
    const path = `/realms/${encodeURIComponent(realmId)}/members?tab=active`;
    await page.evaluate(pushAppRoute, path);
    assert.deepEqual(await page.evaluate(() => window.routes), [path]);
    await page.goBack();
    assert.deepEqual(await page.evaluate(() => window.routes), [path, "/home"]);
  } finally { await page.close(); }
});
