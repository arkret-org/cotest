import { expect, type APIRequestContext } from "@playwright/test";
import { authHeaders, canonicalJson, signedEventEnvelope } from "./coland-api";
import { colandBaseUrl } from "./env";
import type { DpopUserSession } from "./users";

// Only one Inkson tab may own this profile. Wake its existing Account
// subscription with the holder's signed physical delete (account-data §5.3).
// Even a fresh key advances from revision zero to a durable tombstone.
export function prepareHolderPreferenceReset(
  request: APIRequestContext,
  session: Pick<DpopUserSession, "accountId" | "principalControlRealmId">,
  currentGrant: () => Promise<string>,
) {
  const key = "ak.push_rules";
  const event = signedEventEnvelope({
    actorId: { kind: "account", account_id: session.accountId },
    realmId: session.principalControlRealmId,
    kind: "ak.account_data.set",
    payload: { key, expected_server_revision: "0", tombstone: true },
  });
  return {
    eventId: event.event_id,
    async submit() {
      const token = await currentGrant();
      const submit = colandBaseUrl() + "/_arkret/self/actor-private-events";
      const accepted = await request.post(submit, {
        headers: { ...authHeaders(token, "POST", submit), "content-type": "application/json" },
        data: canonicalJson(event),
      });
      expect(accepted.status(), "the holder-signed reset must be accepted").toBe(200);
      const receipt = await accepted.json();
      expect(receipt).toMatchObject({
        event_kind: "ak.account_data.set", accepted_event_id: event.event_id, revision: "1",
      });
      const read = colandBaseUrl() + "/_arkret/self/account-data/" + encodeURIComponent(key);
      const missing = await request.get(read, { headers: authHeaders(token, "GET", read) });
      expect(missing.status()).toBe(404);
      const problem = await missing.json();
      expect(problem).toMatchObject({ account_data_key: key, current_revision: receipt.revision });
      expect(problem).not.toHaveProperty("current_entry");
      return Number(receipt.revision);
    },
  };
}
