import assert from "node:assert/strict";
import test from "node:test";
import { chromium } from "@playwright/test";
import { retryPendingBoard } from "../helpers/board-create-retry.ts";

test("only resume the exact failed Board before a response and within the original deadline", async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.setContent(`<button onclick="window.menu++">Switch board or chat</button>
      <div class="board-empty-state"><h3 class="pending-board-title">Board</h3>
      <p class="muted">Creating</p>
      <button onclick="window.resumed++">Retry creation</button></div>
      <script>window.resumed=0; window.menu=0;</script>`);
    const attempt = (title = "Board", pending = true, deadline = Date.now() + 3000) =>
      retryPendingBoard(page, title, deadline, () => pending);
    const reason = text => page.locator(".muted").evaluate((e, t) => { e.textContent = t; }, text);
    await attempt();
    await reason("Access denied");
    await attempt();
    await reason("MLS state is not converged yet: encryption transition");
    await attempt("Other");
    await attempt("Board", false);
    await attempt("Board", true, Date.now() - 1);
    assert.deepEqual(await page.evaluate(() => [window.menu, window.resumed]), [0, 0]);
    await attempt();
    assert.deepEqual(await page.evaluate(() => [window.menu, window.resumed]), [0, 1]);
  } finally {
    await browser.close();
  }
});
