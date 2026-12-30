import { test } from "../../helpers/joint-fixture";
import { directConversationCase } from "./direct-conversation-case";

test.describe("remote peer", () => {
  test.use({ jointBobServer: "server2" });
  test("cross-station Direct Conversation preserves encrypted Chat and Topic state across participants and reload",
    directConversationCase("normal", true));
});
