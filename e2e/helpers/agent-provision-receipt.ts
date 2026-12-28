import { expect, type Request } from "@playwright/test";

// agent-operations.schema.json binds success to both original producer Events.
export function expectAgentProvisionReceipt(request: Request, result: Record<string, any>) {
  const original = request.postDataJSON();
  const genesis = original.genesis_event.event;
  const provision = original.provision_event.event;
  expect(Object.keys(result).sort()).toEqual([
    "account_authority_base_url", "agent_account_id", "agent_id", "controller_account_id",
    "initial_resolution", "principal_control_realm_id", "station_base_url",
  ]);
  expect(result.agent_id).toBe(genesis.actor_id.account_id.principal_id);
  expect(result.agent_account_id).toEqual(genesis.actor_id.account_id);
  expect(result.controller_account_id).toEqual(provision.actor_id.account_id);
  expect(result.initial_resolution).toEqual(genesis.payload.object.initial_resolution);
  expect(result.initial_resolution.did).toBe(original.did);
  expect(result.principal_control_realm_id).toBe(genesis.event_id.replace(/^ak:event:/, "ak:realm:"));
}
