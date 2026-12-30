import assert from "node:assert/strict";
import test from "node:test";
import { chromium } from "@playwright/test";
import { advanceDeviceReview } from "../helpers/sidecar-device-review.ts";

test("review follows replaced controls without confirming or selecting another device", async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.setContent('<section><button class="sidecar-devices-open" disabled>Open</button></section>');
    const panel = page.locator("section");
    const advance = () => advanceDeviceReview(panel, "device-a");
    assert.equal(await advance(), false);
    await panel.evaluate(element => {
      const open = element.querySelector("button");
      open.disabled = false;
      open.onclick = () => {
        element.innerHTML = '<p class="sidecar-device-id">device-b</p><button class="sidecar-device-review">Review</button>';
        element.querySelector("button").onclick = () => {
          element.innerHTML = '<p class="sidecar-device-scope">Preview</p><button class="sidecar-device-confirm">Confirm</button>';
          element.querySelector("button").onclick = () => element.remove();
        };
      };
    });
    assert.equal(await advance(), false);
    await assert.rejects(advance, /device-b/);
    await panel.locator(".sidecar-device-id").evaluate(row => { row.textContent = "device-a"; });
    assert.equal(await advance(), false);
    assert.equal(await advance(), true);
    assert.equal(await panel.locator(".sidecar-device-confirm").count(), 1);
    await page.close();
    await assert.rejects(advance);
  } finally {
    await browser.close();
  }
});
