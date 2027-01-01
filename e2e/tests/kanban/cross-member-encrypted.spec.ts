import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { expect, test } from "../../helpers/arkret-test";
import { canonicalJson } from "../../helpers/coland-api";
import { assertJointStackNotRequired, createDpopUserSession, openUserPage } from "../../helpers/users";
import { buildEncryptedBoardListCard, addEncryptedDescription, assertCardDecrypts, readyReaderBoard } from "./cross-member-encrypted-board";
import { assertE2eeStorageIsHardened } from "./cross-member-encrypted-vault";
import { encryptedBoardTitle, runEncryptedBoard } from "./encrypted-board-case";

// Every variant owns fresh principals and browser contexts, with no shared
// lifecycle hooks. Preserve ordinary sequential scheduling while allowing the
// remaining independent fault cuts to run after a preceding failure.
test.describe.configure({ mode: "default" });

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const loseResponse of [false, true]) {
  test("creator E2EE plaintext cache is encrypted in IndexedDB and survives reload" +
    (loseResponse ? "; replays atomic Realm bootstrap after response loss" : ""), async ({
    browser,
    request,
  }) => {
    test.setTimeout(240_000);

    const stamp = Date.now();
    const creatorSession = await createDpopUserSession(
      request,
      "e2ee-cache-creator",
    );
    if (!creatorSession) {
      assertJointStackNotRequired(
        "E2EE secure-cache browser acceptance requires coauth DPoP session-grant login",
      );
      test.skip(
        true,
        "coauth DPoP session-grant login is required for MLS encryption",
      );
      return;
    }

    const creator = await openUserPage(browser, creatorSession.user, {
      grantJwt: creatorSession.grantJwt,
      dpopSeedB64url: creatorSession.dpopSeedB64url,
      eventSigningSeedB64url: creatorSession.eventSigningSeedB64url,
      grantId: creatorSession.grantId,
      accountId: creatorSession.accountId,
      principalControlRealmId: creatorSession.principalControlRealmId,
      grantAudience: creatorSession.grantAudience,
      recoveryKey: creatorSession.recoveryKey,
      recoveryMaterialEvidence: creatorSession.recoveryMaterialEvidence,
    });
    const boardTitle = `Secure cache board ${stamp}`;
    const listTitle = `Secure cache list ${stamp}`;
    const cardTitle = `Secure cache card ${stamp}`;
    const privateDescription = `Secure cache private description ${stamp}`;
    const submissions: string[] = [];
    await creator.page.route("**/_arkret/self/events", async route => {
      const req = route.request();
      if (req.method() !== "POST") return route.continue();
      const body = req.postDataJSON();
      if (body.unit_kind !== "ordinary_realm_bootstrap") return route.continue();
      const events = body.events.map((slot: Record<string, any>) => slot.event);
      // ordinary_collaboration permits the alias only after the settings slot.
      const kinds = events.map((event: Record<string, any>) => event.kind);
      expect(kinds).toEqual([
        "ak.realm.create", "ak.realm.profile", "ak.realm.settings.update",
        ...(kinds.includes("ak.realm.alias") ? ["ak.realm.alias"] : []),
        "ak.member.state", "ak.mls.genesis",
      ]);
      expect(events[2].payload.settings.default_strand_id).toBeNull();
      expect(body.events.at(-1).mls_group_state_material).toBeTruthy();
      const key = await req.headerValue("idempotency-key");
      expect(key).toBeTruthy();
      const record = (await readCreatorRecords(creator.page))
        .find(value => value.outbound_queue_item_id === events[0].event_id);
      expect(record?.state).toBe("genesis_staged");
      expect(record?.genesis_event_id).toBe(events.at(-1).event_id);
      expect(canonicalJson(record?.request) === canonicalJson({ ...body, idempotency_key: key })).toBe(true);
      submissions.push(key + req.postData()!);
      expect(new Set(submissions).size).toBe(1);
      const response = await route.fetch();
      expect(response.ok(), await response.text()).toBe(true);
      const result = await response.json();
      expect(result.commits).toHaveLength(events.length);
      for (const [index, commit] of result.commits.entries()) {
        expect(commit.event_id).toBe(events[index].event_id);
        expect(Number(commit.stream_position)).toBe(index);
        expect(Number(commit.governance_generation)).toBe(0);
        expect(commit.previous_commit_id).toBe(index ? result.commits[index - 1].commit_id : null);
      }
      if (loseResponse && submissions.length === 1) return route.abort("failed");
      await route.fulfill({ response });
    });
    try {
      await creator.gotoHome();
      await creator.completeRecoveryKeySetupIfPrompted();
      await creator.acknowledgeRecommendedEncryptionPromptIfVisible();

      const createOptions = {
        title: `Secure cache realm ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join" as const,
        mlsActivated: true,
      };
      const realmId = await creator.createRealm(createOptions);
      if (!creatorSession.recoveryKey) throw new Error("Creator recovery key unavailable");
      await creator.completeMlsAccountRecoveryIfPrompted(creatorSession.recoveryKey);
      const boardId = await buildEncryptedBoardListCard(
        creator.page,
        realmId,
        boardTitle,
        listTitle,
        cardTitle,
        true,
      );
      await addEncryptedDescription(
        creator.page,
        cardTitle,
        privateDescription,
      );
      expect(submissions.length).toBeGreaterThanOrEqual(loseResponse ? 2 : 1);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      const current = async () => (await readCreatorRecords(creator.page))
        .find(record => record.intent.effective_scope.realm_id === realmId)!;
      const before = await current();
      expect(before.state).toBe("ready");
      expect(before.receipt.accepted_genesis_event_id).toBe(before.genesis_event_id);
      await creator.page.reload({ waitUntil: "domcontentloaded" });
      await readyReaderBoard(creator, boardId, boardTitle);
      expect((await current()).receipt).toEqual(before.receipt);
      await assertCardDecrypts(creator, cardTitle, privateDescription);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
    } finally {
      await creator.close();
    }
  });
  }

  for (const fault of [undefined, "calendar-location"] as const) {
    test(encryptedBoardTitle(fault), async ({ browser, request }, testInfo) => {
      await runEncryptedBoard(fault, browser, request, testInfo);
    });
  }
});
