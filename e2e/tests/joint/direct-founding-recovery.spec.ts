import { test } from "../../helpers/joint-fixture";
import { directConversationCase } from "./direct-conversation-case";

test("Direct Conversation resumes a genuinely lost founding acceptance after cold reload without creating another pair", directConversationCase("lost"));

test("Direct Conversation rejects a delayed founding resolve after actual hard logout and shell termination", directConversationCase("logout"));

test("Direct Conversation rejects its old delayed resolve after real OIDC Account and paired Device replacement", directConversationCase("account"));
