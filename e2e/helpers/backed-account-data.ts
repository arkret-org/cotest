import { spawnSync } from "node:child_process";
import { expect, type APIRequestContext, type Browser } from "@playwright/test";
import { authHeaders } from "./coland-api";
import { colandBaseUrl } from "./env";
import { dpopDeviceKeyFromSeedB64url } from "./session-grant-dpop";
import { openDpopUserPage } from "./users";

// Retain only the holder's own accepted upload. The native client verifies its
// signature and policy binding and seals preferences without exporting the MLS secret.
export async function enrollBackedPreferences(
  browser: Browser,
  request: APIRequestContext,
  prefix: string,
) {
  let envelope: Record<string, unknown> | undefined;
  const flow = await openDpopUserPage(browser, request, prefix, {
    beforeNavigate: async (page) => {
      page.on("response", (response) => {
        const path = new URL(response.url()).pathname;
        if (response.status() !== 200 || response.request().method() !== "PUT"
          || !path.startsWith("/_arkret/self/keys/backups/")) return;
        const upload = response.request().postDataJSON();
        if (!upload?.contents?.some((item: { item_kind: string }) =>
          item.item_kind === "mls_account_secret")) return;
        const { initial_active_series_event: _, ...backup } = upload;
        envelope = { ...backup, backup_id: decodeURIComponent(path.split("/").at(-1)!) };
      });
    },
  });
  if (!flow) throw new Error("Account enrollment requires the real joint stack");
  const { session, user, page } = flow;
  try {
    if (!session.recoveryKey) throw new Error("Missing registered recovery material");
    if (!envelope) {
      await page.createRealm({
        title: `Preference enrollment ${Date.now()}`, joinRule: "invite",
        discoverability: "listed", historyAccess: "since_join", mlsActivated: true,
      });
      await page.completeMlsAccountBackupIfPrompted(session.recoveryKey);
    }
    await expect.poll(() => !!envelope, { timeout: 30_000 }).toBe(true);
    const token = await page.currentSessionGrant();
    const url = `${colandBaseUrl()}/_arkret/self/recovery-policy`;
    const response = await request.get(url, { headers: authHeaders(token, "GET", url) });
    expect(response.status()).toBe(200);
    const policy = (await response.json()).active_policy;
    const revision = Number(policy?.policy_revision);
    if (!policy?.policy_id || !Number.isSafeInteger(revision)) throw new Error("Missing active recovery policy");
    const signer = dpopDeviceKeyFromSeedB64url(session.eventSigningSeedB64url);
    const seal = (key: string, plaintext: Record<string, unknown>): Record<string, unknown> => {
      const binary = process.env.INKSON_WIRE_BIN;
      if (!binary) throw new Error("Missing frozen Inkson wire tool");
      const child = spawnSync(binary, ["seal-backed-account-data"], {
        input: JSON.stringify({
          account: session.accountId, device: user.deviceId, signer_public: signer.publicJwk.x,
          recovery_key: session.recoveryKey, policy_id: policy.policy_id, policy_revision: revision,
          envelope, key, plaintext,
        }),
        encoding: "utf8", timeout: 60_000,
      });
      // Never propagate native diagnostics containing sensitive inputs.
      if (child.status !== 0) throw new Error(`Account data sealing failed (exit ${child.status})`);
      return JSON.parse(child.stdout);
    };
    return { session, user, token, seal };
  } finally {
    await page.close();
  }
}
