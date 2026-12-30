import { test } from "../../helpers/joint-fixture";
import { directConversationCase } from "./direct-conversation-case";

test("Direct Conversation rejects Chat Topic and own watch writes after known Contact withdrawal", directConversationCase("withdrawal"));
test("Direct Conversation rejects Chat Topic and own watch writes after participant self leave", directConversationCase("leave"));
