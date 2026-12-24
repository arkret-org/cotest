import type { AppletAuthorityMaterialResponseBody } from "./generated/spec-wire-objects";

type Current = AppletAuthorityMaterialResponseBody["current_states"][number];

export function checkGrantRevision(
  kind: Current["current_state"]["selector"]["kind"],
  revision: Current["current_state"]["revision"],
  head: Current["effective_stream_head"]["stream_position"],
): void {
  if (kind !== "capability_grant" || !revision) {
    throw new Error(`Expected capability_grant with a revision, received ${kind}`);
  }
  if (!Number.isSafeInteger(revision.stream_position) || !Number.isSafeInteger(head)
      || revision.stream_position < 0 || revision.stream_position > head) {
    throw new Error("Invalid capability_grant revision relative to stream head");
  }
}
