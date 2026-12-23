import type { MlsGroupValue } from "./generated/spec-wire-objects.ts";
import { uint64Decimal } from "./uint64-decimal.ts";

// Signed snapshot rows carry effective_scope only in selector.scope_ref.
// Restore it only after the page digest has been verified.
export function snapshotAdmissionCut(
  selector: { kind: string; scope_ref: MlsGroupValue["effective_scope"] },
  value: Omit<MlsGroupValue, "effective_scope">,
  realm: string,
) {
  if (selector.kind !== "mls_group" || !selector.scope_ref || "effective_scope" in value) {
    throw new Error("Invalid projected MLS group selector or duplicate scope");
  }
  return admissionCut({ ...value, effective_scope: selector.scope_ref }, realm);
}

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
