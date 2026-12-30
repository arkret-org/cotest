import { test } from "../../helpers/joint-fixture";
import { directConversationCase } from "./direct-conversation-case";

test("same-server Direct Conversation exchanges encrypted messages and retains them after reload", directConversationCase("normal"));
test("same-server Direct Conversation resumes interrupted preparation and exchanges messages after reload", directConversationCase("interrupted"));
test("same-server Direct Conversation founder sends while the peer device is offline and the peer decrypts after reconnect", directConversationCase("offline"));
