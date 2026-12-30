import { test } from "../../helpers/arkret-test";
import { encryptedBoardTitle, runEncryptedBoard } from "./encrypted-board-case";

test.describe.configure({ mode: "default" });

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const fault of ["station-restart", "member-leave", "member-revoke", "late-join-since-join", "late-join-full-history"] as const) {
    test(encryptedBoardTitle(fault), async ({ browser, request }, testInfo) => {
      await runEncryptedBoard(fault, browser, request, testInfo);
    });
  }
});
