import assert from "node:assert/strict";
import test from "node:test";
import { admissionCut, coveredAfter, snapshotAdmissionCut } from "../helpers/mls-admission-cut.ts";

const realm = "ak:realm:" + "r".repeat(44);
const genesis = "ak:event:" + "g".repeat(44);
const first = "ak:event:" + "a".repeat(44);
const second = "ak:event:" + "b".repeat(44);
const group = {
  effective_scope: { kind: "realm" as const, realm_id: realm },
  genesis_event_id: genesis, current_mls_commit_event_id: genesis, epoch: "0",
  current_key_access_revision: "1", covered_key_access_revision: "1",
  cipher_suite: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", public_tree_ref: "opaque",
};
const basis = admissionCut(group, realm);
const added = admissionCut({ ...group, current_mls_commit_event_id: first, epoch: "1" }, realm);

test("membership and revision equality alone cannot prove an Add", () => {
  assert.equal(coveredAfter(basis, basis), false);
  assert.equal(coveredAfter({ ...added, head: genesis }, basis), false);
  assert.equal(coveredAfter({ ...added, epoch: "0" }, basis), false);
  assert.equal(coveredAfter({ ...added, covered: false }, basis), false);
  assert.equal(coveredAfter(added, basis), true);
});

test("late Welcome needs two distinct accepted transitions of the same group", () => {
  const later = { ...added, head: second, epoch: "2" };
  assert.equal(coveredAfter(added, added), false);
  assert.equal(coveredAfter(later, added), true);
  assert.equal(coveredAfter({ ...later, genesis: first }, added), false);
  assert.equal(coveredAfter({ ...later, revision: "0" }, added), false);
  assert.throws(() => admissionCut(group, realm + "other"));
});

test("admission cuts preserve canonical full-width epoch coordinates", () => {
  const large = { ...basis, epoch: "9007199254740992" };
  assert.equal(coveredAfter({ ...added, epoch: "9007199254740993" }, large), true);
  assert.throws(() => admissionCut({ ...group, epoch: "01" }, realm));
});

test("snapshot MLS cuts restore only the signed selector scope", () => {
  const { effective_scope, ...value } = group;
  const selector = { kind: "mls_group", scope_ref: effective_scope };
  assert.deepEqual(snapshotAdmissionCut(selector, value, realm), basis);
  assert.throws(() => snapshotAdmissionCut(selector, group, realm), /duplicate scope/);
  assert.throws(() => snapshotAdmissionCut(selector, value, "another Realm"), /selected Realm/);
  assert.throws(() => snapshotAdmissionCut({ ...selector, kind: "other" }, value, realm));
});
