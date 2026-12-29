import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { forbiddenWireScanner } from "../helpers/forbidden-wire.ts";

const artifacts = fileURLToPath(new URL("../../../arkret/spec/v1/artifacts", import.meta.url));
const scanner = forbiddenWireScanner(artifacts);

test("Strand creation and patching reject workflow metadata in the owning object", () => {
  for (const field of ["stage", "stage_changed_at", "status"]) {
    const metadata = { fields: { [field]: "closed" } };
    const path = "metadata.fields." + field;
    const created = scanner.scanEvent({ kind: "ak.strand.create", payload: { object: { metadata } } });
    assert.ok(created.some(hit => hit.id === "strand_workflow_metadata" && hit.detail === path));
    for (const patch of [{ [path]: "closed" }, { [path]: { $op: "set", value: "closed" } }, { metadata }]) {
      const hits = scanner.scanEvent({ kind: "ak.strand.update", payload: { patch } });
      assert.ok(hits.some(hit => hit.id === "strand_workflow_metadata" && hit.detail === path));
    }
  }
  assert.deepEqual(scanner.scanEvent({ kind: "ak.strand.update", payload: {
    patch: { metadata: { fields: { jira_status: "custom" } } },
  } }), []);
});

test("patch descendants and ancestor replacement values cannot set assignment or position", () => {
  for (const patch of [
    { "metadata.fields.assignee.detail": "x" },
    { metadata: { fields: { assignee: "x" } } },
    { "metadata.fields": { $op: "set", value: { assignee: "x" } } },
  ]) assert.ok(scanner.scanEvent({ kind: "ak.strand.update", payload: { patch } })
    .some(hit => hit.id === "strand_assignment_metadata"));
  assert.ok(scanner.scanEvent({ kind: "ak.strand.update", payload: {
    patch: { metadata: { $op: "add", value: { fields: { rank: "x" } } } },
  } }).some(hit => hit.id === "strand_position_metadata"));
  assert.ok(scanner.scanEvent({ kind: "ak.space.create", payload: { object: { fields: { rank: "x" } } } })
    .some(hit => hit.id === "fields.rank"));
  assert.deepEqual(scanner.scanEvent({ kind: "ak.space.create", payload: { object: { rank: "x" } } }), []);
});

test("the metadata binding exception covers only the exact declared member", () => {
  const schema = "message.schema.json#/$defs/message_metadata";
  const binding = { sidecar_exchange_binding: {} };
  assert.deepEqual(scanner.scan(binding, "schema_instance", schema), []);
  for (const value of [{ nested: [binding] }, { sidecar_exchange_binding: binding }]) {
    assert.ok(scanner.scan(value, "schema_instance", schema).some(hit => hit.id === "sidecar_exchange_binding"));
  }
  assert.ok(scanner.scanEvent({ kind: "ak.message.create", payload: { content: [binding] } })
    .some(hit => hit.id === "sidecar_exchange_binding"));
  assert.ok(scanner.scanEvent({ kind: "ak.strand.update", payload: {
    patch: { "metadata.fields.sidecar_exchange_binding": "x" },
  } }).some(hit => hit.id === "sidecar_exchange_binding"));
  assert.deepEqual(scanner.scanEvent({ kind: "ak.message.create", payload: { content: { body: "sidecar_exchange_binding" } } }), []);
});

test("the generic ok discriminator is forbidden only at the HTTP response root", () => {
  const schema = "http-problem-details.schema.json";
  assert.ok(scanner.scan({ ok: false }, "http_response", schema).some(hit => hit.id === "ok"));
  assert.deepEqual(scanner.scan({ extra: { ok: false } }, "http_response", schema), []);
  assert.deepEqual(scanner.scan({ ok: false }, "schema_instance", schema), []);
});
