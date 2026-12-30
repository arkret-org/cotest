import { test } from "../../helpers/arkret-test";
import { encryptedBoardTitle, runEncryptedBoard } from "./encrypted-board-case";

test.describe.configure({ mode: "default" });

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const fault of ["history-after-501"] as const) {
    test(encryptedBoardTitle(fault), async ({ browser, request }, testInfo) => {
      await runEncryptedBoard(fault, browser, request, testInfo);
    });
  }
});
