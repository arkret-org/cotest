import type { MlsGroupValue } from "./generated/spec-wire-objects.ts";
import { uint64Decimal } from "./uint64-decimal.ts";

// Retain only public coordinates from the private settings handoff.
export function admissionCut(group: MlsGroupValue, realm: string) {
  if (group.effective_scope.kind !== "realm" || group.effective_scope.realm_id !== realm
    || !/^ak:event:[A-Za-z0-9_-]{44}$/.test(group.genesis_event_id)
    || !/^ak:event:[A-Za-z0-9_-]{44}$/.test(group.current_mls_commit_event_id)) {
    throw new Error("MLS admission cut is missing the selected Realm or its accepted originals");
  }
  const revision = uint64Decimal(group.current_key_access_revision);
  return {
    genesis: group.genesis_event_id,
    head: group.current_mls_commit_event_id,
    epoch: uint64Decimal(group.epoch),
    revision,
    covered: revision === uint64Decimal(group.covered_key_access_revision),
  };
}

export type AdmissionCut = ReturnType<typeof admissionCut>;

// A member can already be present and revisions equal before the Add wins.
// Changing Genesis is a different group, not a later epoch of this group.
export function coveredAfter(cut: AdmissionCut, basis: AdmissionCut): boolean {
  return cut.covered && cut.genesis === basis.genesis && cut.head !== basis.head
    && BigInt(cut.epoch) > BigInt(basis.epoch) && BigInt(cut.revision) >= BigInt(basis.revision);
}
