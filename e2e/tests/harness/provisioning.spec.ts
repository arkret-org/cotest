import { expect, test } from "../../helpers/provisioning-fixture";

test.describe("canonical provisioning @fully-implemented", () => {
  test("the founding grant resolves its principal and device at the Station", async ({
    canonicalProvisioning,
  }) => {
    test.setTimeout(180_000);
    const principal = await canonicalProvisioning.provisionPrincipal("founding");
    const { accountId, grant, deviceId } = principal;
    expect(accountId.principal_id).toMatch(/^ak:did_core:/);
    expect(accountId.station_id).toBe(canonicalProvisioning.station.serviceId);
    expect(grant.audienceId).toBe(accountId.station_id);
    expect(grant.deviceId).toBe(deviceId);
    expect(grant.grantedScope.length).toBeGreaterThan(0);
    expect(principal.recoveryKey.split(/\s+/)).toHaveLength(24);

    const viewer = await canonicalProvisioning.readSelfAccountViewer(principal);
    expect(viewer.status).toBe(200);
    expect(viewer.body.principal_id).toBe(accountId.principal_id);
    expect(deviceIds(viewer.body)).toContain(deviceId);
  });

  test("a grant reads its own account and not a sibling's", async ({
    canonicalProvisioning,
  }) => {
    test.setTimeout(180_000);
    // Two principals founded through the same bridge process. If the bridge
    // leaked state between them — a reused device key, a stale grant, the wrong
    // handoff — this is where it shows, and it would show as one principal
    // reading the other's account rather than as an error.
    const first = await canonicalProvisioning.provisionPrincipal("iso-a");
    const second = await canonicalProvisioning.provisionPrincipal("iso-b");

    const firstRead = await canonicalProvisioning.readSelfAccountViewer(first);
    const secondRead =
      await canonicalProvisioning.readSelfAccountViewer(second);

    expect(firstRead.status).toBe(200);
    expect(secondRead.status).toBe(200);
    expect(firstRead.body.principal_id).toBe(first.accountId.principal_id);
    expect(secondRead.body.principal_id).toBe(second.accountId.principal_id);
    expect(firstRead.body.principal_id).not.toBe(secondRead.body.principal_id);
    expect(deviceIds(firstRead.body)).not.toContain(second.deviceId);
  });
});

function deviceIds(body: Record<string, unknown>): string[] {
  const devices = body.devices;
  expect(
    Array.isArray(devices),
    `account viewer carried no devices: ${JSON.stringify(body)}`,
  ).toBe(true);
  return (devices as Array<Record<string, unknown>>).map((device) =>
    String(device.device_id),
  );
}
