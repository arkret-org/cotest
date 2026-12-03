import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { authorizeWithCurrentAccount, registerUnboundCoauthPasswordAccount } from "../../helpers/coauth-register";
import { coauthBaseUrl } from "../../helpers/env";
import { openRegisteredUserPage } from "../../helpers/users";

async function sessionIds(request: APIRequestContext, base: string): Promise<string[]> {
  const response = await request.get(`${base}/_coauth/self/oauth-sessions?limit=100`);
  expect(response.status()).toBe(200);
  return (await response.json()).sessions.map((session: { id: string }) => session.id);
}

test("provider application sessions are paged, renamed and selectively revoked for the active Inkson account", async ({ browser, request }) => {
  test.setTimeout(360_000);
  const base = coauthBaseUrl()!;
  const alice = await openRegisteredUserPage(browser, request, "session-owner");
  try {
    const page = alice.page.page;
    const api = page.request;
    const discovery = await (await api.get(`${base}/.well-known/openid-configuration`)).json();
    const tokens: { id: string; token: string }[] = [];
    let ids = await sessionIds(api, base);
    for (let i = 0; i < 7; i++) {
      const grant = await authorizeWithCurrentAccount(api, base);
      const result = await api.post(discovery.token_endpoint, { form: {
        grant_type: "authorization_code", client_id: grant.clientId, redirect_uri: grant.redirectUri,
        code: grant.authorizationCode, code_verifier: grant.codeVerifier,
      } });
      expect(result.status()).toBe(200);
      const updated = await sessionIds(api, base);
      const added = updated.filter(id => !ids.includes(id));
      expect(added).toHaveLength(1);
      tokens.push({ id: added[0], token: (await result.json()).access_token });
      ids = updated;
    }

    // Exercise an otherwise working issuer that omits the optional portal extension.
    const metadataRoute = "**/.well-known/openid-configuration";
    await page.route(metadataRoute, async route => {
      const response = await route.fetch();
      const metadata = await response.json();
      delete metadata["org.coauth.bound_sessions_uri"];
      await route.fulfill({ response, json: metadata });
    });
    await page.goto("/settings/account");
    await expect(page.getByText("Your sign-in provider does not offer app login management for this account.")).toBeVisible();
    await expect(page.locator(".settings-app-sessions-open")).toHaveCount(0);
    await page.unroute(metadataRoute);
    await page.reload();
    await page.locator(".settings-app-sessions-open").click();
    const portal = new URL(discovery["org.coauth.bound_sessions_uri"]);
    portal.searchParams.set("principal_id", alice.user.id);
    await expect(page).toHaveURL(portal.href);
    const rows = page.locator(".session-card .session-name");
    await expect(rows).toHaveCount(6);
    const firstPage = await rows.evaluateAll(links => links.map(link => link.getAttribute("href")));
    await page.getByRole("button", { name: "Next", exact: true }).click();
    await expect(rows).toHaveCount(ids.length - 6);
    const secondPage = await rows.evaluateAll(links => links.map(link => link.getAttribute("href")));
    expect(new Set([...firstPage, ...secondPage]).size).toBe(ids.length);
    await page.getByRole("button", { name: "Previous", exact: true }).click();

    const target = tokens.at(-1)!;
    const other = tokens[0];
    await page.locator(`.session-name[href*="${encodeURIComponent(target.id)}"]`).click();
    await page.getByRole("button", { name: "Edit display name" }).click();
    const editor = page.getByRole("dialog");
    await editor.getByLabel("Display name").fill("Work tablet session");
    await editor.getByRole("button", { name: "Save" }).click();
    await expect(page).toHaveURL(portal.href);
    await page.reload();
    await page.getByRole("link", { name: "Work tablet session" }).click();
    await expect(page.locator(".session-id")).toHaveText(target.id);
    await expect(page.getByText("This browser login", { exact: true })).toBeVisible();
    const selected = page.url();
    // A cookie change after the detail page opened cannot act on the prior account.
    const bob = await registerUnboundCoauthPasswordAccount(request, base, { handle: "session-other-" + Date.now() });
    const login = async (handle: string, password: string) => {
      const response = await api.post(`${base}/_coauth/account/auth/login`, { data: { handle, password } });
      expect((await response.json()).status).toBe("success");
    };
    await login(bob.handle, bob.password);
    const denied = page.waitForResponse(response => response.request().method() === "DELETE");
    await page.getByRole("button", { name: "End session", exact: true }).click();
    expect((await denied).status()).toBe(403);
    await expect(page.getByRole("alert").filter({ hasText: "Sign in to the provider with the account you opened these settings for." })).toBeVisible();
    await expect(page).toHaveURL(selected);
    await page.goto(portal.href);
    await expect(page.getByRole("alert").filter({ hasText: "Sign in to the provider with the account you opened these settings for." })).toBeVisible();
    await expect(rows).toHaveCount(0);
    expect((await api.put(`${base}/_coauth/self/oauth-sessions/${encodeURIComponent(target.id)}/name`, { data: { human_name: "unauthorized" } })).status()).toBe(403);
    await login(alice.user.name, "1amTester!");
    const userinfo = async (token: string) => (await api.get(discovery.userinfo_endpoint, {
      headers: { Authorization: `Bearer ${token}` },
    })).status();
    expect(await userinfo(target.token)).toBe(200);
    await page.goto(selected);
    await expect(page.getByRole("heading", { name: "Work tablet session" })).toBeVisible();
    await page.getByRole("button", { name: "End session", exact: true }).click();
    await expect(page).toHaveURL(portal.href);
    expect(await userinfo(target.token)).toBe(401);
    expect(await userinfo(other.token)).toBe(200);
    await page.goto(selected);
    await expect(page.getByText("Ended", { exact: true })).toBeVisible();
    await expect(page.getByText("Another browser login", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "End session", exact: true })).toHaveCount(0);
    await page.goto(portal.href);
    await login(alice.user.name, "1amTester!");
    await page.reload();
    await expect(rows.first()).toBeVisible();
    expect(await sessionIds(api, base)).toEqual(ids.filter(id => id !== target.id));
  } finally {
    await alice.page.close();
  }
});
