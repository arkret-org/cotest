import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "@playwright/test";
import { openDirectChatNotification } from "../helpers/direct-notification.ts";

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });
const realm = "ak:realm:notification-fixture";
const chat = "ak:strand:notification-fixture";

async function fixture(page, wrongRoute = false) {
  await page.route("https://notification-fixture.invalid/**", route => route.fulfill({
    contentType: "text/html", body: `<button class="rail-private-chats" id="open">Private chats</button>
<section class="private-chat-list" hidden>
<button class="private-chat-row">Another peer</button><div class="notice-activity"><button class="notice-activity-toggle" id="decoy">Unread</button></div>
<button class="private-chat-row is-active">Current peer</button><div class="notice-activity"><button class="notice-activity-toggle" id="toggle">Unread (1)</button>
<div class="navigation-notice" hidden><button class="notice-source" id="target">Message</button></div></div></section>
<div class="direct-structure"><select aria-label="Chat"><option value="main">Main</option><option value="${chat}">Actual chat, 1 unread</option></select></div>
<script>
document.getElementById('open').onclick = () => document.querySelector('section').hidden = false;
document.getElementById('toggle').onclick = () => document.querySelector('.navigation-notice').hidden = false;
document.getElementById('decoy').onclick = () => history.pushState(null, '', '/wrong-realm');
document.getElementById('target').onclick = () => {
  document.querySelector('select').value = ${JSON.stringify(chat)};
  document.querySelector('select').selectedOptions[0].textContent = 'Actual chat';
  history.pushState(null, '', ${JSON.stringify(wrongRoute ? '/wrong-route' : `/direct/${realm}/${chat}`)});
};
</script>` }));
  await page.goto(`https://notification-fixture.invalid/direct/${realm}/main`);
}

test("the active peer's unread activity opens the exact Chat", async () => {
  const page = await browser.newPage();
  try {
    await fixture(page);
    await openDirectChatNotification(page, realm, chat);
    assert.equal(new URL(page.url()).pathname, `/direct/${realm}/${chat}`);
  } finally { await page.close(); }
});


test("a notification that opens the wrong Chat fails verification", async () => {
  const page = await browser.newPage();
  try {
    await fixture(page, true);
    await assert.rejects(openDirectChatNotification(page, realm, chat));
  } finally { await page.close(); }
});
