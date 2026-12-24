import assert from "node:assert/strict";
import test from "node:test";
import { checkGrantRevision } from "../helpers/applet-grant-revision.ts";

test("grant revision must be present and bounded by the effective head", () => {
  const revision = { commit_id: "commit", stream_position: 3 };
  assert.throws(() => checkGrantRevision("capability_grant", undefined, 3), /revision/);
  assert.throws(() => checkGrantRevision("agent_action_request_decision", revision, 3), /capability_grant/);
  assert.throws(() => checkGrantRevision("capability_grant", revision, 2), /stream head/);
  checkGrantRevision("capability_grant", revision, 3);
  checkGrantRevision("capability_grant", revision, 4);
});
