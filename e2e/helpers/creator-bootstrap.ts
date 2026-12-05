import type { Page } from "@playwright/test";
import { readOutboundVaults } from "./outbound-vault";

// Holder diagnostics are fixture evidence, never portable authority proof.
export async function readCreatorRecords(page: Page, checkpointCoordinates = false): Promise<Record<string, any>[]> {
  return (await readOutboundVaults(page, false, checkpointCoordinates)).flatMap(vault =>
    (vault.state.creator_bootstrap_records ?? []).map((record: Record<string, any>) => ({
      ...record, queue_items: vault.state.items, ready_index: vault.state.creator_ready_index ?? [],
      vault_commit_position: vault.state.commit_position,
      ...(checkpointCoordinates ? { checkpoint_coordinates: vault.checkpoints } : {}),
    })));
}
