import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "@playwright/test";
import { clickCardSave } from "../helpers/card-save.ts";
import { clickEnabledButton } from "../helpers/button-activation.ts";

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

async function fixture(run) {
  const page = await browser.newPage();
  try {
    await page.setContent('<form class="card-detail-edit-form"><button type="button" class="card-detail-save-button">Save</button></form>');
    await page.evaluate(() => {
      window.activations = 0;
      document.querySelector("button").addEventListener("click", () => { window.activations++; });
    });
    await run(page, page.locator("form"));
  } finally { await page.close(); }
}

test("control: a single click can lose its activation when readiness changes at pointerdown", async () => {
  await fixture(async (page, form) => {
    await page.evaluate(() => {
      document.querySelector("button").addEventListener("pointerdown", event => {
        event.currentTarget.disabled = true;
        setTimeout(() => { document.querySelector("button").disabled = false; }, 150);
      }, { once: true });
    });
    await form.locator("button").click();
    assert.equal(await page.evaluate(() => window.activations), 0);
  });
});

test("a disabled pointer handoff retries the same editor to exactly one trusted click", async () => {
  await fixture(async (page, form) => {
    await page.evaluate(() => {
      document.querySelector("button").addEventListener("pointerdown", event => {
        event.currentTarget.disabled = true;
        setTimeout(() => { document.querySelector("button").disabled = false; }, 150);
      }, { once: true });
    });
    await clickCardSave(form, 3_000);
    assert.equal(await page.evaluate(() => window.activations), 1);
  });
});

test("an activated slow operation is never clicked again", async () => {
  await fixture(async (page, form) => {
    await page.evaluate(() => {
      document.querySelector("button").onclick = () => {
        setTimeout(() => { document.querySelector("form").remove(); }, 400);
      };
    });
    await clickCardSave(form, 3_000);
    await page.waitForTimeout(500);
    assert.equal(await page.evaluate(() => window.activations), 1);
  });
});

test("continuous denial remains a failure with no activation", async () => {
  await fixture(async (page, form) => {
    await form.locator("button").evaluate(button => { button.disabled = true; });
    await assert.rejects(clickCardSave(form, 300));
    assert.equal(await page.evaluate(() => window.activations), 0);
  });
});

test("an interrupted gesture cannot submit a different draft on the same form", async () => {
  await fixture(async (page, form) => {
    await form.evaluate(form => {
      form.insertAdjacentHTML("afterbegin", '<input value="original">');
      form.querySelector("button").addEventListener("pointerdown", event => {
        event.currentTarget.disabled = true;
        form.querySelector("input").value = "replacement";
        setTimeout(() => { form.querySelector("button").disabled = false; }, 50);
      }, { once: true });
    });
    await assert.rejects(clickEnabledButton(form, "button", {
      action: "send", owner: "composer", timeout: 3_000,
      draft: { selector: "input", value: "original" },
    }), /draft changed/);
    assert.equal(await page.evaluate(() => window.activations), 0);
  });
});

test("a retained draft after refusal is never activated twice", async () => {
  await fixture(async (page, form) => {
    await form.evaluate(form => {
      form.insertAdjacentHTML("afterbegin", '<textarea>original</textarea>');
      form.querySelector("button").addEventListener("pointerdown", event => {
        event.currentTarget.disabled = true;
        setTimeout(() => { form.querySelector("button").disabled = false; }, 100);
      }, { once: true });
    });
    await clickEnabledButton(form, "button", {
      action: "send", owner: "composer", timeout: 3_000,
      draft: { selector: "textarea", value: "original" },
    });
    assert.equal(await page.evaluate(() => window.activations), 1);
    assert.equal(await form.locator("textarea").inputValue(), "original");
  });
});

test("a replacement editor never receives the previous editor's Save", async () => {
  await fixture(async (page, form) => {
    await page.evaluate(() => {
      document.querySelector("button").onpointerdown = event => {
        event.currentTarget.disabled = true;
        const replacement = document.createElement("form");
        replacement.className = "card-detail-edit-form";
        replacement.innerHTML = '<button type="button" class="card-detail-save-button">Save</button>';
        replacement.querySelector("button").onclick = () => { window.activations++; };
        document.querySelector("form").replaceWith(replacement);
      };
    });
    await assert.rejects(clickCardSave(form, 3_000), /editor retired/);
    assert.equal(await page.evaluate(() => window.activations), 0);
  });
});

test("a poll opener loses a single disabled pointer gesture and the shared primitive opens it once", async () => {
  for (const reliable of [false, true]) {
    const page = await browser.newPage();
    try {
      await page.setContent('<div class="chat-composer"><button type="button" class="open-poll-composer-button">Poll</button></div>');
      await page.evaluate(() => {
        window.activations = 0;
        const button = document.querySelector("button");
        button.addEventListener("pointerdown", event => {
          event.currentTarget.disabled = true;
          setTimeout(() => { button.disabled = false; }, 150);
        }, { once: true });
        button.onclick = () => {
          window.activations++;
          const input = document.createElement("input");
          input.className = "poll-question-input";
          document.querySelector(".chat-composer").append(input);
        };
      });
      if (reliable) {
        await clickEnabledButton(page.locator(".chat-composer"), ".open-poll-composer-button", {
          action: "open poll", owner: "chat composer", timeout: 3_000,
        });
      } else await page.locator("button").click();
      assert.equal(await page.locator(".poll-question-input").count(), reliable ? 1 : 0);
      assert.equal(await page.evaluate(() => window.activations), reliable ? 1 : 0);
    } finally { await page.close(); }
  }
});
