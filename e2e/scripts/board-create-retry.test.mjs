import assert from "node:assert/strict";
import test from "node:test";
import { chromium } from "@playwright/test";
import { retryPendingBoard, submitBoardOnce } from "../helpers/board-create-retry.ts";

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
    let checks = 0;
    await retryPendingBoard(page, "Board", Date.now() + 3000, () => ++checks === 1);
    assert.deepEqual(await page.evaluate(() => [window.menu, window.resumed]), [0, 0]);
    await attempt();
    assert.deepEqual(await page.evaluate(() => [window.menu, window.resumed]), [0, 1]);
  } finally {
    await browser.close();
  }
});

test("a delayed Board refusal never reactivates the draft, even with a stale MLS retry visible", async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.route("https://board.test/", route => route.fulfill({
      contentType: "text/html", body: `
        <div class="board-create-dialog">
          <label class="new-board-title-input"><input value="Board"></label>
          <button class="create-board-space-button" onclick="submitBoard()">Create</button>
        </div>
        <div class="board-empty-state"><h3>Board</h3>
          <p class="muted">MLS state is not converged yet: encryption transition</p>
          <button onclick="submitBoard()">Retry creation</button>
        </div>
        <script>
          window.activations = 0;
          function submitBoard() {
            window.activations++;
            fetch("/_arkret/self/events", { method: "POST", headers: { dpop: "fixture" }, body: "fixture" });
          }
        </script>`,
    }));
    await page.goto("https://board.test/");
    const endpoint = "https://board.test/_arkret/self/events";
    let requests = 0;
    await page.route(endpoint, async route => {
      requests++;
      await page.waitForTimeout(800);
      await route.fulfill({ status: 403, body: "" });
    });
    const submit = deadline => submitBoardOnce(page, "Board", deadline, request => request.url() === endpoint);
    await assert.rejects(submit(Date.now() - 1), /original Board creation deadline expired/);
    assert.equal(await page.evaluate(() => window.activations), 0);
    const response = await submit(Date.now() + 5000);
    assert.equal(response.status(), 403);
    assert.equal(requests, 1);
    assert.equal(await page.evaluate(() => window.activations), 1);
  } finally {
    await browser.close();
  }
});
