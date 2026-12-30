import { expect, type Locator } from "@playwright/test";
import { requireTransientProbeError } from "./optional-probe.ts";

// A refreshed device roster replaces the opener with a list, then a preview.
// Never wait on a retired control for the whole action timeout. This helper
// may only navigate to the preview, never confirm or allocate a KeyPackage.
export async function advanceDeviceReview(panel: Locator, target: string): Promise<boolean> {
  if (await panel.locator(".sidecar-device-scope").isVisible()) return true;
  const open = panel.locator(".sidecar-devices-open:enabled");
  const choice = panel.locator(".sidecar-device-id");
  const select = panel.locator(".sidecar-device-review:enabled");
  try {
    if (await open.isVisible()) {
      await open.press("Enter", { timeout: 1_500 });
    } else if (await choice.isVisible() && await select.isVisible()) {
      expect((await choice.innerText({ timeout: 1_500 })).trim()).toBe(target);
      await select.press("Enter", { timeout: 1_500 });
    }
  } catch (error) {
    requireTransientProbeError(error);
  }
  return false;
}
