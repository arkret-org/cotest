import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "@playwright/test";
import { ensurePermissionEditorOpen, submitGrantInEditor } from "../helpers/permission-editor.ts";

test("two grants in a retained editor open it once and wait for distinct accepted IDs", async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.setContent(`
      <button class="advanced-access-toggle">Manage permissions</button>
      <section class="realm-settings-content">
        <div class="security-advanced-controls" hidden>
          <label class="cap-grant-id-input"><input></label>
          <button class="cap-grant-submit-button">Grant</button>
        </div>
        <div class="write-status"></div>
      </section>
      <script>
        window.toggles = 0;
        window.submits = 0;
        const editor = document.querySelector(".security-advanced-controls");
        document.querySelector(".advanced-access-toggle").onclick = () => {
          window.toggles++;
          editor.hidden = !editor.hidden;
        };
        document.querySelector(".cap-grant-submit-button").onclick = () => {
          const token = ++window.submits === 1 ? "A" : "B";
          setTimeout(() => {
            document.querySelector("input").value = "ak:grant:" + token.repeat(44);
            document.querySelector(".write-status").textContent = "Permission granted. Grant ID: …";
          }, 100);
        };
      </script>`);
    for (const token of ["A", "B"]) {
      await ensurePermissionEditorOpen(page);
      assert.equal(await submitGrantInEditor(page), "ak:grant:" + token.repeat(44));
    }
    assert.deepEqual(await page.evaluate(() => [window.toggles, window.submits]), [1, 2]);
  } finally {
    await browser.close();
  }
});
