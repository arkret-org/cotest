import { prepareHolderPreferenceReset } from "../../helpers/holder-preference";
import { storedSnapshotRows } from "../../helpers/snapshot-pages";
import { contentHistoryProof } from "../../helpers/content-history-proof";
import { openNewBoard, addBoardList, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import { restartRunnerStation } from "../../helpers/station-runtime";
import { proveKanbanHistoryTail, seedKanbanHistory } from "../../helpers/kanban-history";
import { observeRequestCost } from "../../helpers/request-cost";
import { acceptPrivateRealmInvitation } from "../../helpers/private-realm-invitation";
import { waitForDurableCurrentCut } from "../../helpers/durable-current-cut";
import type { CommitStreamHead } from "../../helpers/generated/spec-wire-objects";
import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { installSubscriptionCut, isHttpSubscriptionPath } from "../../helpers/subscription-cut";
import os from "node:os";
import { readFileSync } from "node:fs";
import path from "node:path";
import { rm, writeFile } from "node:fs/promises";
import { installCardPlacementFault } from "../../helpers/card-placement-fault";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { expect, test, type Page } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { accountActorId, assertAuthoritySubmitOutcome, authHeaders, canonicalJson, grantCapabilityEventApi, queryRealmEventsApi, readCommitStreamHeadApi, retypeEventDerivedId, scanRealmStreamApi, sdkEventDerivedObjectId, signedEventEnvelope, submitSignedEventApi, wireErrCode } from "../../helpers/coland-api";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { stepShot } from "../../helpers/screenshots";
import { selfPathGrantHeaders } from "../../helpers/session-grant-dpop";
import { activateRealmMlsApi, readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";
import { installMlsOutboundFault } from "../../helpers/mls-outbound-fault";
import { selectProductOptionByKey } from "../../helpers/product-select";
import { assertJointStackNotRequired, createDpopUserSession, canonicalSessionOptions, issueInviteLocatorToken, openDpopUserPageFromSession, openUserPage, type JointUserPage } from "../../helpers/users";
import { selectBoard, buildEncryptedBoardListCard, addEncryptedDescription, assertCardDecrypts, dismissRecoveryNags, readyReaderBoard, openReaderBoard, openTimelineDuringClaimCut } from "./cross-member-encrypted-board";
import { damageCreatorVault, readCreatorIntents, waitForMlsCommit, assertE2eeStorageIsHardened } from "./cross-member-encrypted-vault";


// Every variant owns fresh principals and browser contexts, with no shared
// lifecycle hooks. Preserve ordinary sequential scheduling while allowing the
// remaining independent fault cuts to run after a preceding failure.
test.describe.configure({ mode: "default" });

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const cut of ["none", "create_response_loss", "device_evidence_unavailable", "genesis_response_loss", "artifact_install_failure", "ready_publish_failure", "genesis_superseded", "genesis_rejected", "genesis_rejected_winner", "genesis_rejected_accepted", "quarantine_record", "quarantine_private", "quarantine_queue", "quarantine_index", "quarantine_write_failure"] as const) {
  const quarantineCut = cut.startsWith("quarantine_");
  const loseCreateResponse = cut === "create_response_loss";
  const loseDeviceEvidence = cut === "device_evidence_unavailable";
  const loseGenesisResponse = cut === "genesis_response_loss";
  const failArtifactInstall = cut === "artifact_install_failure";
  const failReadyPublish = cut === "ready_publish_failure";
  const failLocalPublication = failArtifactInstall || failReadyPublish;
  const winnerAfterRejection = cut === "genesis_rejected_winner";
  const competingGenesisWins = cut === "genesis_superseded" || winnerAfterRejection;
  const rejectedOriginalAccepted = cut === "genesis_rejected_accepted";
  const rejectGenesis = cut === "genesis_rejected" || rejectedOriginalAccepted;
  test("creator E2EE plaintext cache is encrypted in IndexedDB and survives reload" +
    (loseCreateResponse ? "; recovers accepted-create response loss before epoch zero" : "") +
    (loseDeviceEvidence ? "; Device evidence unavailable keeps acceptance before randomness" : "") +
    (loseGenesisResponse ? "; reconciles exact accepted Genesis after response loss and unavailable query" : "") +
    (failArtifactInstall ? "; retries the whole accepted artifact install after durable write failure" : "") +
    (failReadyPublish ? "; publishes ready and its send-gate index atomically after durable write failure" : "") +
    (competingGenesisWins ? "; stops the losing queue after a distinct accepted Genesis wins" : "") +
    (rejectGenesis ? "; retains a terminal rejection and explicitly opens a new verified attempt" : "") +
    (winnerAfterRejection ? "; preserves a real Station rejection before resolving its winner" : "") +
    (rejectedOriginalAccepted ? "; quarantines a rejected original independently proved accepted" : "") +
    (quarantineCut ? `; quarantines ${cut.replace("quarantine_", "")} inconsistency without erasing recovery material` : ""), async ({
    browser,
    request,
  }, testInfo) => {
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
    const submittedCreateIds = new Set<string>();
    const submittedGenesisIds = new Set<string>();
    let frozenCreateBytes: string | undefined;
    let frozenCreateKey: string | undefined;
    let cutRealmId: string | undefined;
    let intentAtCut: Record<string, any> | undefined;
    let cutActive = loseCreateResponse;
    let deviceCutActive = loseDeviceEvidence;
    let deviceCutSeen = false;
    let epochUnitAtCut: Record<string, any> | undefined;
    let genesisCutActive = loseGenesisResponse;
    let acceptedGenesisAtCut: Record<string, any> | undefined;
    let signedGenesisAtCut: Record<string, any> | undefined;
    let competingWinnerId: string | undefined;
    let rejectionActive = rejectGenesis;
    let closedRejection: Record<string, any> | undefined;
    await creator.page.route(/\/_arkret\/self\/streams\/scan(?:\?.*)?$/, async (route) => {
      if (genesisCutActive && acceptedGenesisAtCut) {
        const descriptor = JSON.parse(readFileSync(new URL(
          "../../../../arkret/spec/v1/artifacts/registry/error-code-registry.json", import.meta.url,
        ), "utf8")).codes.find((entry: { code: string; status: string }) =>
          entry.code === "temporarily_unavailable" && entry.status === "active");
        if (!descriptor) throw new Error("missing temporarily_unavailable descriptor");
        await route.fulfill({ status: descriptor.http_status, contentType: "application/problem+json", body: JSON.stringify({
          type: descriptor.type_uri, title: descriptor.title, status: descriptor.http_status, detail: "creator exact query cut",
        }) });
        return;
      }
      await route.continue();
    });
    await creator.page.route(/\/_arkret\/self\/keys\/lookup(?:\?.*)?$/, async (route) => {
      if (!deviceCutActive || route.request().method() !== "POST") return route.continue();
      const selectors = route.request().postDataJSON()?.device_key_selectors;
      const creatorSelector = {
        account_id: creatorSession.accountId,
        device_ids: [creatorSession.user.deviceId],
      };
      // Only interrupt the exact creator evidence read. Unrelated directory
      // queries must still reach their Station.
      if (!Array.isArray(selectors) || canonicalJson(selectors) !== canonicalJson([creatorSelector])) {
        return route.continue();
      }
      if (!deviceCutSeen) {
        const record = (await readCreatorRecords(creator.page)).find((value) =>
          value.state === "realm_accepted" && submittedCreateIds.has(value.intent.scope_create_event_id));
        if (!record) return route.continue();
        deviceCutSeen = true;
        cutRealmId = record.intent.effective_scope.realm_id;
        intentAtCut = record.intent;
      }
      await route.fulfill({ status: 200, contentType: "application/json", body: canonicalJson({
        device_keys: [],
        failures: [{
          account_id: creatorSession.accountId, device_id: creatorSession.user.deviceId,
          reason_code: "device_directory_unavailable",
        }],
      }) });
    });
    await creator.page.route(/\/_arkret\/self\/events(?:\?.*)?$/, async (route) => {
      const payload = route.request().postDataJSON() as Record<string, any>;
      const create = payload.events?.[0]?.event;
      if (payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.scope_ref.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find(
          (value) => value.intent.effective_scope.realm_id === payload.event.scope_ref.realm_id,
        );
        expect(record, "Genesis submission must retain its formal durable creator record").toBeDefined();
        submittedGenesisIds.add(payload.event.event_id);
        expect(record!.state).toBe("genesis_queued");
        expect(record!.epoch_zero.encrypted_private_state.length).toBeGreaterThan(0);
        expect(payload.mls_group_state_material).toEqual({
          group_info_base64url: Buffer.from(record!.epoch_zero.group_info_bytes).toString("base64url"),
          ratchet_tree_base64url: Buffer.from(record!.epoch_zero.ratchet_tree_bytes).toString("base64url"),
        });
        const unsigned = { ...payload.event };
        delete unsigned.producer_proof;
        expect(record!.epoch_zero.unsigned_genesis.event).toEqual(unsigned);
        expect(record!.epoch_zero.unsigned_genesis.event.created_at).toBe(payload.event.created_at);
        expect(payload.event.payload).not.toHaveProperty("created_at");
        expect(record!.queued_genesis.signed_genesis.event).toEqual(payload.event);
        expect(record!.queued_genesis.canonical_signed_bytes).toEqual(Array.from(new TextEncoder().encode(canonicalJson(payload.event))));
        expect(record!.queued_genesis.outbound_queue_item_id).toBe(payload.event.event_id);
        expect(record!.queue_items.find((item: Record<string, any>) => item.submission.event_id === payload.event.event_id).submission.request).toEqual(payload);
        if (epochUnitAtCut) expect(record!.epoch_zero).toEqual(epochUnitAtCut);
        const pin = record!.governance_evidence;
        expect(pin.accepted_create.accepted_event).toEqual(record!.accepted_create.accepted_event);
        expect(pin.governance_binding).toEqual(record!.intent.proposed_group_genesis_binding.proposed_group_genesis_binding);
        expect(pin.canonical_proposal_bytes).toEqual(Array.from(new TextEncoder().encode(canonicalJson(record!.intent.proposed_group_genesis_binding))));
        expect(pin.creator_authority.kind).toBe("device");
        const creatorDeviceAuthority = pin.creator_authority.evidence;
        expect(creatorDeviceAuthority.account_id).toEqual(record!.intent.owner_actor_id.account_id);
        expect(creatorDeviceAuthority.device_id).toBe(record!.intent.creator_device_id);
        expect(record!.intent.creator_endpoint).toEqual({ kind: "device", device_id: creatorDeviceAuthority.device_id });
        expect(creatorDeviceAuthority.projection.authorized_device_generation).toEqual(expect.any(Number));
        expect(creatorDeviceAuthority.projection.authorized_device_generation).toBe(creatorDeviceAuthority.generation.current_device_generation);
        expect(storedSnapshotRows(pin.genesis_absence, payload.event.scope_ref.realm_id).some(
          (entry: Record<string, any>) => entry.selector?.kind === "mls_group" && entry.selector.scope_ref.realm_id === payload.event.scope_ref.realm_id,
        )).toBe(false);
        expect(record!.accepted_create.accepted_event).toEqual(record!.intent.signed_scope_create_unit.events[0].event);
        expect(record!.accepted_create.covering_commit.event_id).toBe(record!.intent.scope_create_event_id);
        expect(record!.genesis_absence.manifest.realm_id).toBe(payload.event.scope_ref.realm_id);
        expect(record!.genesis_absence.manifest.visible_stream_heads.some(
          (head: Record<string, any>) => head.stream_ref.kind === "realm" && head.stream_ref.realm_id === payload.event.scope_ref.realm_id,
        )).toBe(true);
        expect(storedSnapshotRows(record!.genesis_absence, payload.event.scope_ref.realm_id).some(
          (entry: Record<string, any>) => entry.selector?.kind === "mls_group" && entry.selector.scope_ref.realm_id === payload.event.scope_ref.realm_id,
        )).toBe(false);
      }
      if (rejectionActive && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.scope_ref.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.scope_ref.realm_id)!;
        cutRealmId = payload.event.scope_ref.realm_id;
        intentAtCut = record.intent;
        epochUnitAtCut = record.epoch_zero;
        signedGenesisAtCut = record.queued_genesis;
        // Fixture-only ordinary Event admission refusal. Production owns the
        // durable cut and obtains fresh authenticated absence on explicit retry.
        await route.fulfill({ status: 403, contentType: "application/problem+json", body: JSON.stringify({
          type: "https://arkret.org/problems/capability_denied", title: "Capability denied",
          status: 403, detail: "creator terminal rejection fixture",
        }) });
        return;
      }
      if (competingGenesisWins && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.scope_ref.realm_id.replace("ak:realm:", "ak:event:"))) {
        const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.scope_ref.realm_id)!;
        cutRealmId = payload.event.scope_ref.realm_id;
        intentAtCut = record.intent;
        epochUnitAtCut = record.epoch_zero;
        signedGenesisAtCut = record.queued_genesis;
        if (!competingWinnerId) {
          // A separate fixture client wins the real Station CAS. It never
          // installs its private material into the losing browser vault.
          competingWinnerId = await activateRealmMlsApi(request, {
            id: creatorSession.user.id, deviceId: creatorSession.user.deviceId,
            token: creatorSession.grantJwt,
          }, cutRealmId!, { stationId: creatorSession.accountId.station_id });
          expect(competingWinnerId).not.toBe(payload.event.event_id);
        }
        if (winnerAfterRejection) { await route.continue(); }
        else { await route.abort("connectionfailed"); }
        return;
      }
      if (genesisCutActive && payload.event?.kind === "ak.mls.genesis"
        && submittedCreateIds.has(payload.event.scope_ref.realm_id.replace("ak:realm:", "ak:event:"))) {
        submittedGenesisIds.add(payload.event.event_id);
        if (!acceptedGenesisAtCut) {
          const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === payload.event.scope_ref.realm_id)!;
          const response = await route.fetch();
          expect(response.ok()).toBe(true);
          acceptedGenesisAtCut = await response.json();
          assertAuthoritySubmitOutcome(acceptedGenesisAtCut!, payload.event, "accepted Genesis response loss");
          cutRealmId = payload.event.scope_ref.realm_id;
          intentAtCut = record.intent;
          epochUnitAtCut = record.epoch_zero;
          signedGenesisAtCut = record.queued_genesis;
        }
        await route.abort("connectionfailed");
        return;
      }
      if (payload.event?.kind === "ak.mls.genesis" && payload.event.scope_ref.realm_id === cutRealmId) {
        submittedGenesisIds.add(payload.event.event_id);
      }
      if (create?.kind === "ak.realm.create") {
        const intents = await readCreatorIntents(creator.page);
        const intent = intents.find((value) => value.scope_create_event_id === create.event_id);
        expect(intent, "the closed MLS intent must be durable before the first create request").toBeDefined();
        expect(intent!.owner_actor_id).toEqual(create.actor_id);
        expect(intent!.effective_scope).toEqual({ kind: "realm", realm_id: create.event_id.replace("ak:event:", "ak:realm:") });
        expect(intent!.creator_signer_method).toBe(create.producer_proof.verification_method);
        const key = await route.request().headerValue("idempotency-key");
        expect(key).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        frozenCreateKey ??= key!;
        expect(key).toBe(frozenCreateKey);
        expect(payload).not.toHaveProperty("idempotency_key");
        expect(intent!.signed_scope_create_unit).toEqual({ ...payload, idempotency_key: key });
        submittedCreateIds.add(create.event_id);
        frozenCreateBytes ??= route.request().postData()!;
        expect(route.request().postData(), "create recovery must retain the original signed request bytes").toBe(frozenCreateBytes);
        if (cutActive) {
          if (!cutRealmId) {
            const response = await route.fetch();
            expect(response.ok(), "the real authority must accept the create before response loss").toBe(true);
            const outcome = await response.json();
            expect(outcome.unit_kind).toBe("ordinary_realm_bootstrap");
            expect(outcome.status).toMatch(/^(committed|duplicate)$/);
            expect(outcome.commits).toHaveLength(payload.events.length);
            payload.events.forEach((submission: Record<string, any>, index: number) => {
              assertAuthoritySubmitOutcome({ status: outcome.status, commit: outcome.commits[index] },
                submission.event, "accepted create response loss");
            });
            intentAtCut = intent;
            cutRealmId = intent!.effective_scope.realm_id;
          }
          await route.abort("connectionfailed");
          return;
        }
      }
      await route.continue();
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
      let realmId: string;
      if (failLocalPublication) {
        await creator.page.evaluate((targetState) => {
          const original = SubtleCrypto.prototype.encrypt;
          SubtleCrypto.prototype.encrypt = async function(algorithm, key, data) {
            const bytes = ArrayBuffer.isView(data)
              ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
              : new Uint8Array(data);
            let state: Record<string, any> | undefined;
            try { state = JSON.parse(new TextDecoder().decode(bytes)); } catch { /* unrelated encryption */ }
            const record = state?.creator_bootstrap_records?.find((value: Record<string, any>) => value.state === targetState);
            if (record) {
              (window as any).__creatorPublicationCut = record;
              throw new DOMException("creator durable publication cut", "OperationError");
            }
            return original.call(this, algorithm, key, data);
          };
        }, failArtifactInstall ? "artifacts_converged" : "ready");
      }
      if (loseCreateResponse || loseDeviceEvidence || loseGenesisResponse || failLocalPublication || competingGenesisWins || rejectGenesis) {
        // Submit through the real wizard, then destroy its runtime at the
        // accepted-create response or current Device evidence boundary.
        await creator.gotoSetup();
        const wizard = creator.page.locator(".realm-lifecycle-strand").last();
        const title = wizard.locator(".realm-title-input input, .realm-title-input textarea");
        if (!(await title.isVisible().catch(() => false))) {
          await wizard.getByRole("button", { name: /^Basics/ }).first().click();
        }
        await title.fill(createOptions.title);
        await wizard.locator(".new-realm-next-button").first().click();
        await selectProductOptionByKey(wizard.locator(".realm-discoverability-input"), createOptions.discoverability);
        await selectProductOptionByKey(wizard.locator(".realm-policy-join-rule-input"), createOptions.joinRule);
        await selectProductOptionByKey(wizard.locator(".realm-policy-history-access-input"), createOptions.historyAccess);
        await selectProductOptionByKey(wizard.locator(".realm-mls-activation-input"), "after_create");
        await wizard.locator(".new-realm-next-button").first().click();
        await wizard.locator(".create-realm-button").click();
        if (failLocalPublication) {
          await expect.poll(() => creator.page.evaluate(() => (window as any).__creatorPublicationCut?.intent.effective_scope.realm_id), { timeout: 120_000 }).toBeTruthy();
          cutRealmId = await creator.page.evaluate(() => (window as any).__creatorPublicationCut.intent.effective_scope.realm_id);
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(before.state).toBe(failArtifactInstall ? "genesis_accepted" : "artifacts_converged");
          expect(before.ready_receipt).toBeUndefined();
          expect(before.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === cutRealmId)).toHaveLength(0);
          expect(before.accepted_genesis.accepted.event).toEqual(before.queued_genesis.signed_genesis.event);
          expect(Boolean(before.artifacts)).toBe(failReadyPublish);
          intentAtCut = before.intent;
          epochUnitAtCut = before.epoch_zero;
          signedGenesisAtCut = before.queued_genesis;
          acceptedGenesisAtCut = before.accepted_genesis.accepted;
          await creator.page.waitForTimeout(500);
          const still = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(still.state).toBe(before.state);
          expect(still.epoch_zero).toEqual(epochUnitAtCut);
        }
        let resumedBeforeGenesisCut = false;
        await expect.poll(async () => {
          if (!cutRealmId && !resumedBeforeGenesisCut && (loseGenesisResponse || competingGenesisWins || rejectGenesis)) {
            const openRealm = wizard.locator(".realm-setup-done").getByRole("link", { name: /Open (?:Realm|workspace)/i });
            if (await openRealm.isVisible().catch(() => false)) {
              // A real unavailable snapshot can stop setup before our target
              // cut. Re-enter its accepted Realm and resume the same record.
              resumedBeforeGenesisCut = true;
              await openRealm.click();
            }
          }
          return cutRealmId;
        }, { timeout: 120_000 }).toBeTruthy();
        if (competingGenesisWins) {
          await expect.poll(() => competingWinnerId, { timeout: 60_000 }).toBeTruthy();
          if (winnerAfterRejection) {
            await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
              { timeout: 60_000 }).toBe("rejected");
            const refused = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(refused.rejection.reason_code).toBe("mls_activation_irreversible");
            expect(refused.rejection.authority_problem.status).toBe(409);
            expect(refused.queue_items.find((item: Record<string, any>) => item.submission.event_id === refused.rejection.event_id).status).toBe("failed");
            await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
            await expect(creator.page.locator(".creator-mls-retry-button")).toBeVisible({ timeout: 60_000 });
            expect((await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!.rejection).toEqual(refused.rejection);
            let unavailableDecisions = 0;
            const captureUnavailable = async (response: import("@playwright/test").Response) => {
              if (!response.url().includes("/_arkret/self/realm-state-snapshots/head/resolve") || response.status() !== 503) return;
              const problem = await response.json().catch(() => undefined);
              if (problem?.type === "https://arkret.org/problems/realm_state_snapshot_unavailable") unavailableDecisions += 1;
            };
            creator.page.on("response", captureUnavailable);
            try {
              for (let attempt = 0; attempt < 3; attempt += 1) {
                const beforeUnavailable = unavailableDecisions;
                const retry = creator.page.locator(".creator-mls-retry-button");
                await expect(retry).toBeEnabled();
                await retry.click();
                await expect.poll(async () => {
                  const record = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                  if (record.state === "superseded") return true;
                  return unavailableDecisions > beforeUnavailable && await retry.isEnabled().catch(() => false)
                    && (await creator.page.locator(".creator-mls-retry").textContent())?.includes("realm_state_snapshot_unavailable");
                }, { timeout: 60_000 }).toBeTruthy();
                const afterRetry = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                if (afterRetry.state === "superseded") break;
                // A real issuance-cut change leaves the exact rejection intact.
                // A second explicit product action repeats the verified query.
                expect(afterRetry.state).toBe("rejected");
                expect(afterRetry.rejection).toEqual(refused.rejection);
                expect(afterRetry.intent).toEqual(refused.intent);
                expect(afterRetry.rejected_record).toEqual(refused.rejected_record);
                expect(afterRetry.queue_items).toEqual(refused.queue_items);
                expect(afterRetry.ready_index).toHaveLength(0);
                expect(submittedGenesisIds.size).toBe(1);
              }
            } finally { creator.page.off("response", captureUnavailable); }
          }
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state, { timeout: 60_000 }).toBe("superseded");
          const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(terminal.intent).toEqual(intentAtCut);
          expect(terminal.winner.accepted.event.event_id).toBe(competingWinnerId);
          const losingAttempt = terminal.loser_record.rejected_record ?? terminal.loser_record;
          expect(losingAttempt.epoch_zero).toEqual(epochUnitAtCut);
          expect(losingAttempt.queued_genesis).toEqual(signedGenesisAtCut);
          expect(terminal.loser_genesis).toEqual([signedGenesisAtCut!.outbound_queue_item_id, signedGenesisAtCut!.canonical_bytes_digest]);
          expect(terminal.queue_items.some((item: Record<string, any>) => item.submission.event_id === terminal.loser_genesis[0])).toBe(false);
          expect(terminal.ready_index).toHaveLength(0);
          expect(terminal.ready_receipt).toBeUndefined();
          const current = await readScopeMlsGroupCurrentApi(request, creatorSession.grantJwt, cutRealmId!);
          expect(current!.genesis_event_id).toBe(competingWinnerId);
          expect(current!.public_tree_ref).toBe(terminal.winner.accepted.event.payload.ratchet_tree_ref);
          const historyBefore = await queryRealmEventsApi(request, creatorSession.grantJwt, cutRealmId!);
          // Space titles are encrypted metadata too. A losing private group
          // cannot author even a Board until lawful winner material is acquired.
          const assertBoardCreateBlocked = async () => {
            await expect(creator.page.locator(".kanban-panel")).toBeVisible({ timeout: 60_000 });
            await openNewBoard(creator.page);
            await creator.page.locator(".new-board-title-input :is(input,textarea)").fill(boardTitle);
            await expect(creator.page.locator(".create-board-space-button")).toBeDisabled();
          };
          await creator.page.goto(`/kanban/${cutRealmId!}`, { waitUntil: "domcontentloaded" });
          await assertBoardCreateBlocked();
          const afterNavigation = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterNavigation.state).toBe("superseded");
          expect(afterNavigation.winner).toEqual(terminal.winner);
          expect(afterNavigation.loser_record).toEqual(terminal.loser_record);
          expect(submittedGenesisIds.size).toBe(1);
          await creator.page.reload({ waitUntil: "domcontentloaded" });
          await assertBoardCreateBlocked();
          const afterReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterReload.state).toBe("superseded");
          expect(afterReload.winner).toEqual(terminal.winner);
          expect(afterReload.loser_record).toEqual(terminal.loser_record);
          expect(afterReload.queue_items.some((item: Record<string, any>) => item.submission.event_id === terminal.loser_genesis[0])).toBe(false);
          expect(afterReload.ready_index).toHaveLength(0);
          expect(submittedGenesisIds.size).toBe(1);
          expect(submittedCreateIds.size).toBe(1);
          expect(await queryRealmEventsApi(request, creatorSession.grantJwt, cutRealmId!)).toEqual(historyBefore);
          await stepShot(creator.page, testInfo, "A-superseded-loser-stays-unwritable-after-reload");
          return;
        }
        if (rejectGenesis) {
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
            { timeout: 60_000 }).toBe("rejected");
          const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          closedRejection = terminal.rejection;
          expect(terminal.intent).toEqual(intentAtCut);
          expect(terminal.rejected_record.epoch_zero).toEqual(epochUnitAtCut);
          expect(terminal.rejected_record.queued_genesis).toEqual(signedGenesisAtCut);
          expect(closedRejection!.event_id).toBe(signedGenesisAtCut!.outbound_queue_item_id);
          expect(closedRejection!.canonical_bytes_digest).toBe(signedGenesisAtCut!.canonical_bytes_digest);
          expect(closedRejection!.reason_code).toBe("capability_denied");
          expect(closedRejection!.stage).toBe("authority_submit");
          expect(closedRejection!.authority_problem.status).toBe(403);
          const rejectedSnapshot = closedRejection!.last_verified.current_snapshot;
          expect(rejectedSnapshot.manifest.realm_id).toBe(cutRealmId);
          expect(storedSnapshotRows(rejectedSnapshot, cutRealmId!).some(entry =>
            entry.selector.kind === "mls_group" && entry.selector.scope_ref.kind === "realm"
              && entry.selector.scope_ref.realm_id === cutRealmId,
          ), "the rejected attempt retained a complete Genesis absence proof").toBe(false);
          const stopped = terminal.queue_items.find((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id);
          expect(stopped.status).toBe("failed");
          expect(stopped.last_problem).toEqual(closedRejection!.authority_problem);
          expect(stopped.settled_at).toBeTruthy();
          expect(terminal.ready_index).toHaveLength(0);
          if (rejectedOriginalAccepted) {
            const url = `${colandBaseUrl()}/_arkret/self/events`;
            const response = await request.post(url, {
              data: canonicalJson(stopped.submission.request),
              headers: { "content-type": "application/json", ...selfPathGrantHeaders({
                deviceKey: creatorSession.deviceKey, grantJwt: creatorSession.grantJwt, method: "POST", url,
              }) },
            });
            expect(response.ok(), "the actual Station accepts the exact previously rejected original fixture").toBe(true);
            const outcome = await response.json();
            assertAuthoritySubmitOutcome(outcome, stopped.submission.request.event, "accepted original contradicting local rejection");
            rejectionActive = false;
            await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
            for (let retry = 0; retry < 3; retry += 1) {
              await expect(creator.page.locator(".creator-mls-retry-button").first()).toBeEnabled({ timeout: 60_000 });
              await creator.page.locator(".creator-mls-retry-button").first().click();
              await expect.poll(async () => {
                const current = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
                if (current.state === "quarantined") return "quarantined";
                if (await creator.page.locator(".creator-mls-retry").filter({ hasText: "realm_state_snapshot_unavailable" }).count()) return "retryable_unavailable";
                return "pending";
              }, { timeout: 60_000 }).not.toBe("pending");
              const current = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
              if (current.state === "quarantined") break;
              expect(current.state).toBe("rejected");
              expect(current.rejection).toEqual(terminal.rejection);
              expect(current.rejected_record).toEqual(terminal.rejected_record);
              expect(current.queue_items).toEqual(terminal.queue_items);
            }
            const quarantined = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(quarantined.state).toBe("quarantined");
            expect(quarantined.intent).toEqual(terminal.intent);
            expect(quarantined.diagnostic.last_state).toBe("rejected");
            expect(quarantined.diagnostic.invariant).toBe("accepted_result");
            expect(quarantined.diagnostic.event_id).toBe(closedRejection!.event_id);
            expect(quarantined.diagnostic.accepted_winner.kind).toBe("winner");
            expect(quarantined.diagnostic.accepted_winner.winner.accepted.event).toEqual(stopped.submission.request.event);
            expect(quarantined.diagnostic.recovery_record.rejection).toEqual(terminal.rejection);
            expect(quarantined.diagnostic.recovery_record.rejected_record).toEqual(terminal.rejected_record);
            expect(quarantined.ready_index).toHaveLength(0);
            await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
            await expect(creator.page.locator(".creator-mls-retry-button")).toHaveCount(0);
            await creator.page.reload({ waitUntil: "domcontentloaded" });
            await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
            const reopened = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
            expect(reopened.diagnostic).toEqual(quarantined.diagnostic);
            expect(reopened.intent).toEqual(terminal.intent);
            expect(submittedGenesisIds.size).toBe(1);
            expect(submittedCreateIds.size).toBe(1);
            await stepShot(creator.page, testInfo, "A-rejected-original-accepted-conflict-stays-quarantined");
            return;
          }
          await creator.page.goto(`/chat/${encodeURIComponent(cutRealmId!)}`, { waitUntil: "domcontentloaded" });
          await expect(creator.page.locator(".creator-mls-retry-button")).toBeVisible({ timeout: 60_000 });
          const afterReentry = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(afterReentry.state).toBe("rejected");
          expect(afterReentry.rejection).toEqual(closedRejection);
          expect(submittedGenesisIds.size).toBe(1);
          let holdRetryAbsence = true;
          let retryAbsenceCuts = 0;
          let releaseRetryAbsence!: () => void;
          const retryAbsenceResponse = new Promise<void>(resolve => { releaseRetryAbsence = resolve; });
          let freshAbsenceResponses = 0;
          let freshAttemptStartedAt = Number.POSITIVE_INFINITY;
          creator.page.on("response", response => {
            const request = response.request();
            if (response.status() !== 200 || request.method() !== "POST"
              || new URL(response.url()).pathname !== "/_arkret/self/streams/scan"
              || request.timing().startTime < freshAttemptStartedAt) return;
            const query = request.postDataJSON() as { stream_ref: { realm_id?: string } };
            if (query.stream_ref.realm_id === cutRealmId) freshAbsenceResponses++;
          });
          await creator.page.route(/\/_arkret\/self\/streams\/scan(?:\?.*)?$/, async (route) => {
            const query = route.request().postDataJSON() as Record<string, any>;
            if (holdRetryAbsence && query.stream_ref.realm_id === cutRealmId) {
              retryAbsenceCuts += 1;
              await retryAbsenceResponse;
              await route.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({
                type: "https://arkret.org/problems/temporarily_unavailable", title: "Temporarily unavailable",
                status: 503, detail: "creator new-attempt absence cut",
              }) });
            } else { await route.fallback(); }
          });
          try {
            await creator.page.locator(".creator-mls-retry-button").click();
            await expect.poll(() => retryAbsenceCuts, { timeout: 60_000 }).toBeGreaterThan(0);
            await expect(creator.page.locator(".creator-mls-retry-button")).toBeDisabled();
          } finally {
            releaseRetryAbsence();
          }
          await expect(creator.page.locator(".creator-mls-retry-button")).toBeEnabled({ timeout: 60_000 });
          const blocked = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(blocked.state).toBe("rejected");
          expect(blocked.rejection).toEqual(closedRejection);
          expect(submittedGenesisIds.size).toBe(1);
          holdRetryAbsence = false;
          freshAttemptStartedAt = Date.now();
          rejectionActive = false;
          epochUnitAtCut = undefined;
          signedGenesisAtCut = undefined;
          await creator.page.locator(".creator-mls-retry-button").click();
          await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)?.state,
            { timeout: 90_000 }).toBe("ready");
          const retried = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(retried.intent).toEqual(intentAtCut);
          expect(retried.closed_attempts).toEqual([closedRejection]);
          expect(retried.queue_items.some((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id)).toBe(false);
          expect(retried.queued_genesis.outbound_queue_item_id).not.toBe(closedRejection!.event_id);
          const freshCut = retried.governance_evidence.accepted_create.authority_root;
          const rejectedCut = closedRejection!.last_verified.accepted_create.authority_root;
          for (const basis of [freshCut, rejectedCut]) {
            expect(basis.account_id).toEqual(creatorSession.accountId);
            expect(basis.session_grant_ref).toEqual({
              issuer_id: creatorSession.grantIssuerId,
              id: creatorSession.grantId,
            });
            expect(basis.snapshot.manifest.realm_id).toBe(cutRealmId);
            storedSnapshotRows(basis.snapshot, cutRealmId!);
            expect(Number.isSafeInteger(basis.request_sequence)).toBe(true);
            expect(basis.request_sequence).toBeGreaterThan(0);
          }
          expect(freshCut.session_epoch).toBe(rejectedCut.session_epoch);
          expect(freshCut).not.toHaveProperty("current_assertion");
          expect(freshCut.realm_genesis).toEqual(rejectedCut.realm_genesis);
          expect(Date.parse(freshCut.snapshot.manifest.created_at))
            .toBeGreaterThanOrEqual(Date.parse(rejectedCut.snapshot.manifest.created_at));
          // Re-entering the route recreates the consumer and its local counter.
          // The final ready cut is also later than the SDK's actual reopen cut.
          // Prove an independent successful absence read after this retry;
          // SDK reopen_rejected separately rejects reuse of its exact old read.
          await expect.poll(() => freshAbsenceResponses, { timeout: 30_000,
            message: "the explicit new attempt must consume a fresh successful absence query" })
            .toBeGreaterThan(0);
          expect(submittedGenesisIds.size).toBe(2);
          epochUnitAtCut = undefined;
          signedGenesisAtCut = undefined;
        }
        if (loseDeviceEvidence) {
          expect(deviceCutSeen).toBe(true);
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId);
          expect(before!.state).toBe("realm_accepted");
          expect(before!.governance_evidence).toBeUndefined();
        }
        if (loseGenesisResponse) {
          const before = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === cutRealmId)!;
          expect(before.state).toBe("genesis_queued");
          expect(before.accepted_genesis, "HTTP acceptance cannot bypass the unavailable exact query").toBeUndefined();
          expect(before.epoch_zero).toEqual(epochUnitAtCut);
          expect(before.queued_genesis).toEqual(signedGenesisAtCut);
        } else if (!failLocalPublication && !rejectGenesis) {
          expect(submittedGenesisIds.size, "the crash cut precedes every Genesis submission").toBe(0);
        }
        realmId = cutRealmId!;
        await stepShot(creator.page, testInfo, loseGenesisResponse ? "A-genesis-response-and-query-lost" : loseDeviceEvidence ? "A-device-evidence-unavailable" : "A-accepted-create-response-lost");
        await creator.page.goto(`/chat/${encodeURIComponent(realmId)}`, { waitUntil: "domcontentloaded" });
        cutActive = false;
        deviceCutActive = false;
        genesisCutActive = false;
      } else {
        realmId = await creator.createRealm(createOptions);
      }
      expect(submittedCreateIds.size).toBe(1);
      const intentBeforeReload = (await readCreatorIntents(creator.page)).find(
        (intent) => intent.effective_scope.realm_id === realmId,
      );
      expect(intentBeforeReload).toBeDefined();
      if (loseCreateResponse || loseDeviceEvidence || loseGenesisResponse || failLocalPublication) expect(intentBeforeReload).toEqual(intentAtCut);
      const boardId = await buildEncryptedBoardListCard(
        creator.page,
        realmId,
        boardTitle,
        listTitle,
        cardTitle,
        true,
        (loseCreateResponse || loseDeviceEvidence || loseGenesisResponse || failLocalPublication)
          ? { request, session: creatorSession, originalIntent: intentAtCut!,
          submittedCreateIds, submittedGenesisIds } : undefined,
      );
      await addEncryptedDescription(
        creator.page,
        cardTitle,
        privateDescription,
      );
      if (loseCreateResponse || loseDeviceEvidence || loseGenesisResponse || failLocalPublication) {
        expect(submittedGenesisIds.size, "background recovery must author one Genesis for the original scope").toBe(1);
        expect(submittedCreateIds.size).toBe(1);
      }

      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      const recordBeforeReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
      const pinBeforeReload = recordBeforeReload.governance_evidence;
      if (rejectGenesis) expect(recordBeforeReload.closed_attempts).toEqual([closedRejection]);
      expect(recordBeforeReload.state).toBe("ready");
      const readyReceipt = recordBeforeReload.ready_receipt;
      expect(readyReceipt.accepted_genesis_event_id).toBe(recordBeforeReload.accepted_genesis.accepted.event.event_id);
      expect(readyReceipt.accepted_genesis_digest).toBe(recordBeforeReload.accepted_genesis.accepted_bytes_digest);
      expect(readyReceipt.immutable_genesis_binding).toEqual(recordBeforeReload.governance_evidence.governance_binding);
      expect(readyReceipt.accepted_artifact_ref).toBe(readyReceipt.accepted_genesis_event_id);
      expect(readyReceipt.ready_commit_position).toBeGreaterThan(0);
      expect(readyReceipt.ready_commit_position).toBeLessThanOrEqual(recordBeforeReload.vault_commit_position);
      expect(recordBeforeReload.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
      expect(recordBeforeReload.artifacts.accepted_artifact_ref).toBe(readyReceipt.accepted_artifact_ref);
      expect(recordBeforeReload.artifacts.consistency_checks.group_info_bytes).toEqual(recordBeforeReload.epoch_zero.group_info_bytes);
      expect(recordBeforeReload.artifacts.consistency_checks.ratchet_tree_bytes).toEqual(recordBeforeReload.epoch_zero.ratchet_tree_bytes);
      const accepted = recordBeforeReload.accepted_genesis;
      expect(accepted.accepted.event).toEqual(recordBeforeReload.queued_genesis.signed_genesis.event);
      expect(accepted.canonical_accepted_bytes).toEqual(recordBeforeReload.queued_genesis.canonical_signed_bytes);
      expect(accepted.accepted_bytes_digest).toBe(recordBeforeReload.queued_genesis.canonical_bytes_digest);
      const ledger = recordBeforeReload.queue_items.find((item: Record<string, any>) => item.submission.event_id === accepted.accepted.event.event_id);
      expect(ledger.status).toBe("committed");
      expect(ledger.submission.state.commit).toEqual(accepted.accepted.commit);
      expect(ledger.settled_at).toBeTruthy();
      if (acceptedGenesisAtCut) expect(accepted.accepted.commit).toEqual(acceptedGenesisAtCut.commit);
      if (signedGenesisAtCut) expect(recordBeforeReload.queued_genesis).toEqual(signedGenesisAtCut);
      expect(recordBeforeReload.epoch_zero).toBeDefined();
      expect(recordBeforeReload.queued_genesis).toBeDefined();
      if (epochUnitAtCut) expect(recordBeforeReload.epoch_zero).toEqual(epochUnitAtCut);
      expect(pinBeforeReload).toBeDefined();
      await stepShot(creator.page, testInfo, "A-secure-cache-before-reload");

      await creator.page.reload({ waitUntil: "domcontentloaded" });
      await readyReaderBoard(creator, boardId, boardTitle);
      expect((await readCreatorIntents(creator.page)).find(
        (intent) => intent.effective_scope.realm_id === realmId,
      )).toEqual(intentBeforeReload);
      expect(submittedCreateIds.size).toBe(1);
      expect((await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!.governance_evidence).toEqual(pinBeforeReload);
      const recordAfterReload = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
      expect(recordAfterReload.state).toBe("ready");
      if (rejectGenesis) {
        expect(recordAfterReload.closed_attempts).toEqual([closedRejection]);
        expect(submittedGenesisIds.size).toBe(2);
        expect(recordAfterReload.queue_items.some((item: Record<string, any>) => item.submission.event_id === closedRejection!.event_id)).toBe(false);
      }
      expect(recordAfterReload.ready_receipt).toEqual(readyReceipt);
      expect(recordAfterReload.artifacts).toEqual(recordBeforeReload.artifacts);
      expect(recordAfterReload.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
      expect(recordAfterReload.accepted_genesis).toEqual(recordBeforeReload.accepted_genesis);
      expect(recordAfterReload.epoch_zero).toEqual(recordBeforeReload.epoch_zero);
      expect(recordAfterReload.queued_genesis).toEqual(recordBeforeReload.queued_genesis);
      await assertCardDecrypts(creator, cardTitle, privateDescription);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      await stepShot(creator.page, testInfo, "B-secure-cache-after-reload");
      if (quarantineCut) {
        if (cut === "quarantine_write_failure") {
          // The mounted board can recover the record as soon as it changes.
          // Release its writers before staging the damage for the next boot.
          const idleUrl = new URL("/__cotest__/unmounted-board", creator.page.url()).href;
          await creator.page.route(idleUrl, route => route.fulfill({
            status: 200, contentType: "text/html", body: "<!doctype html><title>Board closed</title>",
          }), { times: 1 });
          await creator.page.goto(idleUrl, { waitUntil: "load" });
        }
        const damaged = await damageCreatorVault(creator.page, realmId, cut);
        const genesisCount = submittedGenesisIds.size;
        const genesisId = damaged.queued_genesis.outbound_queue_item_id;
        const boardUrl = `/kanban/${realmId}/board/${boardId}`;
        if (cut === "quarantine_write_failure") {
          await creator.page.addInitScript(() => {
            (window as any).__creatorQuarantineWriteCut = {
              installed: false,
              queryPresent: new URL(location.href).searchParams.has("creator-vault-write-cut"),
              encryptCalls: 0,
              vaultCalls: 0,
              quarantineCalls: 0,
            };
            if (!new URL(location.href).searchParams.has("creator-vault-write-cut")) return;
            (window as any).__creatorQuarantineWriteCut.installed = true;
            const original = SubtleCrypto.prototype.encrypt;
            SubtleCrypto.prototype.encrypt = async function(algorithm, key, data) {
              (window as any).__creatorQuarantineWriteCut.encryptCalls += 1;
              const bytes = ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data);
              let value: Record<string, any> | undefined;
              try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch { /* unrelated encryption */ }
              if (Array.isArray(value?.creator_bootstrap_records)) {
                (window as any).__creatorQuarantineWriteCut.vaultCalls += 1;
              }
              if (value?.creator_bootstrap_records?.some((record: Record<string, any>) => record.state === "quarantined")) {
                (window as any).__creatorQuarantineWriteCut.quarantineCalls += 1;
                (window as any).__creatorQuarantineWriteFailed = true;
                throw new DOMException("creator quarantine durable write cut", "OperationError");
              }
              return original.call(this, algorithm, key, data);
            };
          });
          await creator.page.goto(`${boardUrl}?creator-vault-write-cut=1`, { waitUntil: "domcontentloaded" });
          await expect.poll(() => creator.page.evaluate(() => Boolean((window as any).__creatorQuarantineWriteFailed)), { timeout: 60_000 }).toBe(true);
          const pending = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
          const { queue_items, ready_index, vault_commit_position, ...pendingRecord } = pending;
          expect(pendingRecord, "failed quarantine publication must retain the entire prior durable record").toEqual(damaged);
          expect(ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toEqual([readyReceipt]);
          await expect(creator.page.locator(".creator-mls-quarantined")).toHaveCount(0);
        }
        await creator.page.goto(boardUrl, { waitUntil: "domcontentloaded" });
        await expect.poll(async () => (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)?.state, { timeout: 60_000 }).toBe("quarantined");
        const terminal = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
        expect(terminal.intent).toEqual(damaged.intent);
        expect(terminal.diagnostic.last_state).toBe("ready");
        expect(terminal.diagnostic.invariant).toBeTruthy();
        if (cut === "quarantine_private" || cut === "quarantine_write_failure") expect(terminal.diagnostic.invariant).toBe("private_material");
        expect(terminal.diagnostic.invariant_detail).toBeTruthy();
        expect(terminal.diagnostic.reason_code).toMatch(/^creator_.+_mismatch$/);
        expect(terminal.diagnostic.detected_at).toBeTruthy();
        expect(terminal.diagnostic.event_id).toBe(genesisId);
        expect(terminal.diagnostic.canonical_bytes_digest).toBe(damaged.queued_genesis.canonical_bytes_digest);
        expect(terminal.diagnostic.outbound_queue_item_id).toBe(genesisId);
        expect(terminal.diagnostic.recovery_record).toEqual(damaged);
        expect(terminal.diagnostic.accepted_winner).toEqual({ kind: "original", acceptance: damaged.accepted_genesis });
        expect(terminal.diagnostic.recovery_queue_items.some((item: Record<string, any>) => item.submission.event_id === genesisId)).toBe(true);
        expect(terminal.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toHaveLength(0);
        expect(terminal.ready_receipt).toBeUndefined();
        await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
        await expect(creator.page.locator(".creator-mls-retry-button")).toHaveCount(0);
        await expect(creator.page.locator(".kanban-column").filter({ hasText: listTitle }).first().locator(".add-card-button")).toBeDisabled();
        const createCount = submittedCreateIds.size;
        await creator.page.reload({ waitUntil: "domcontentloaded" });
        await expect(creator.page.locator(".creator-mls-quarantined").first()).toBeVisible({ timeout: 60_000 });
        const reopened = (await readCreatorRecords(creator.page)).find((value) => value.intent.effective_scope.realm_id === realmId)!;
        expect(reopened.diagnostic).toEqual(terminal.diagnostic);
        expect(reopened.intent).toEqual(terminal.intent);
        expect(reopened.ready_index.filter((receipt: Record<string, any>) => receipt.effective_scope.realm_id === realmId)).toHaveLength(0);
        await expect(creator.page.locator(".kanban-column").filter({ hasText: listTitle }).first().locator(".add-card-button")).toBeDisabled();
        expect(submittedCreateIds.size).toBe(createCount);
        expect(submittedGenesisIds.size).toBe(genesisCount);
        await stepShot(creator.page, testInfo, "C-quarantined-original-survives-reload-with-closed-send-gate");
      }
    } catch (error) {
      if (cut === "quarantine_write_failure") {
        const counters = await creator.page.evaluate(() => {
          const value = (window as any).__creatorQuarantineWriteCut;
          const count = (key: string) => Number.isSafeInteger(value?.[key]) && value[key] >= 0 ? value[key] : null;
          return {
            installed: value?.installed === true,
            query_present: value?.queryPresent === true,
            encrypt_calls: count("encryptCalls"),
            vault_calls: count("vaultCalls"),
            quarantine_calls: count("quarantineCalls"),
            write_failed: (window as any).__creatorQuarantineWriteFailed === true,
          };
        }).catch(() => ({ unavailable: true }));
        const file = testInfo.outputPath("creator-quarantine-write-counters.json");
        await writeFile(file, JSON.stringify(counters));
        await testInfo.attach("creator-quarantine-write-counters", { path: file, contentType: "application/json" });
      }
      const records = await readCreatorRecords(creator.page, true).catch(() => []);
      const retryButton = creator.page.locator(".creator-mls-retry-button");
      const retryButtonCount = await retryButton.count().catch(() => 0);
      const publicRetryState = {
        retry_button_count: retryButtonCount,
        retry_button_enabled: retryButtonCount === 1 && await retryButton.isEnabled().catch(() => false),
        durable_state_counts: Object.fromEntries(["rejected", "ready", "quarantined"].map(state =>
          [state, records.filter(record => record.state === state).length])),
      };
      const publicRetryFile = testInfo.outputPath("creator-retry-public-failure.json");
      await writeFile(publicRetryFile, JSON.stringify(publicRetryState));
      await testInfo.attach("creator-retry-public-failure", { path: publicRetryFile, contentType: "application/json" });
      const retryStatus = await creator.page.locator(".creator-mls-retry").allTextContents().catch(() => []);
      const safeStatus = retryStatus.filter((text) =>
        !/bearer |recovery_key|mnemonic|access_token|dpop:|eyJ[A-Za-z0-9_-]+\./i.test(text));
      await testInfo.attach("safe-creator-failure-coordinates", { contentType: "application/json",
        body: JSON.stringify({ cut, retryStatus: safeStatus,
          quarantineWriteCut: cut === "quarantine_write_failure"
            ? await creator.page.evaluate(() => (window as any).__creatorQuarantineWriteCut ?? null).catch(() => null)
            : undefined,
          records: records.map((record) => ({
          scope: record.intent.effective_scope, state: record.state,
          rejectionReason: record.rejection?.reason_code,
          quarantineReason: record.diagnostic?.reason_code,
          accepted: record.accepted_genesis?.accepted.event.event_id,
          winner: record.winner?.accepted.event.event_id,
          checkpoints: record.checkpoint_coordinates,
          queue: (record.queue_items ?? []).map((item: Record<string, any>) => ({
            kind: item.submission.request.event?.kind, status: item.status,
          })),
        })) }, null, 2) });
      throw error;
    } finally {
      await creator.close();
    }
  });
  }

  for (const fault of [undefined, "commit-response-lost", "welcome-before-durable", "welcome-response-lost", "retryable-unavailable", "private-state-blocked", "late-transition-tail", "card-before-send", "card-create-response-lost", "card-move-response-lost", "station-restart", "member-leave", "member-revoke", "late-join-since-join", "late-join-full-history", "history-after-501", "requests-websocket", "requests-http-fallback", "calendar-location"] as const) {
    test("bob joins an MLS-encrypted realm and decrypts alice's encrypted card content; survives reload; bob's own card projects back to alice" + (fault === "calendar-location" ? "; encrypted calendar location survives member cold recovery" : fault ? `; recovers ${fault}` : "") + (!fault || fault === "calendar-location" ? " @community-collaboration-gate" : ""), async ({
      browser,
      request,
    }, testInfo) => {
      // The full two-browser MLS flow (recovery-key setup, create, board+card,
      // encrypt, invite, Welcome, join, cross-member decrypt, reload, reverse
      // direction) does not fit the 180s default — mirror the sibling MLS browser
      // budget so it does not time out mid-flow.
      // This branch commits 501 individually signed Strands before running
      // the same browser recovery and cross-member write checks as the others.
      test.setTimeout(fault === "history-after-501" ? 1_800_000 : 600_000);

      const lateJoin = fault === "late-join-since-join" || fault === "late-join-full-history";
      const stamp = Date.now();
      const aliceSession = await createDpopUserSession(request, "xmenc-alice");
      if (!aliceSession) {
        // Do not silently green-skip the crown-jewel cross-member decrypt path on
        // the joint harness; fail loud when the stack is declared present.
        assertJointStackNotRequired(
          "cross-member encrypted kanban requires coauth DPoP session-grant login",
        );
        test.skip(
          true,
          "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
        );
        return;
      }

      const alice = aliceSession.user;
      const profileName = `cotest-card-placement-${stamp}`;
      const profile = fault?.startsWith("card-") ? path.join(os.tmpdir(), profileName) : undefined;
      const readerProfileName = `cotest-history-reader-${stamp}`;
      const readerProfile = fault === "history-after-501"
        ? path.join(os.tmpdir(), readerProfileName) : undefined;
      const costs: Array<{ reader: string; cost: ReturnType<typeof observeRequestCost> }> = [];
      let subscriptionCut: Awaited<ReturnType<typeof installSubscriptionCut>> | undefined;
      const requestCase = fault === "requests-websocket" || fault === "requests-http-fallback";
      const observeAlice = async (page: Page) => {
        costs.push({ reader: "alice", cost: observeRequestCost(page) });
        if (requestCase) subscriptionCut = await installSubscriptionCut(page, fault === "requests-http-fallback");
      };
      const aliceFlow = await openDpopUserPageFromSession(browser, aliceSession,
        { persistentUserDataDir: profile, beforeNavigate: observeAlice });
      expect(aliceFlow).toBeTruthy();
      let alicePage = aliceFlow!.page;
      const currentAliceGrant = () => alicePage.currentSessionGrant();
      let bobPage: JointUserPage | undefined;
      let carolPage: JointUserPage | undefined;
      let outboundFault: Awaited<ReturnType<typeof installMlsOutboundFault>> | undefined;
      let cardFault: Awaited<ReturnType<typeof installCardPlacementFault>> | undefined;
      const privateClaimResolve = /\/_arkret\/self\/keys\/keypackage-claims\/resolve(?:\?.*)?$/;
      let privateClaimRouteOwner: Page | undefined;
      let historyStage = "before-seed";
      let preJoinPosition = 0;
      let holdPrivateState = fault === "private-state-blocked";
      let privateReadCuts = 0;

      const boardTitle = `Enc XM Board ${stamp}`;
      const listTitle = `Todo-${stamp}`;
      const aliceCard = `Alice secret card ${stamp}`;
      const aliceDescription = `Alice private detail ${stamp}`;
      const bobCard = `Bob reply card ${stamp}`;
      const bobDescription = `Bob private reply ${stamp}`;
      const bobEditOfAliceCard = `Bob edited Alice card ${stamp}`;
      const aliceEditOfBobCard = `Alice edited Bob card ${stamp}`;
      let retainedBoard: { boardId: string; listId: string; eventId: string; streamPosition: number } | undefined;

      try {
        // The session opener already bootstraps Home. A second hard navigation
        // interrupts its first backup publication before this flow has begun.
        await alicePage.completeRecoveryKeySetupIfPrompted();
        await alicePage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(aliceSession.recoveryKey), "Alice retains her confirmed account Recovery Key").toBe(true);
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);

        // 1) Alice creates an EMPTY realm, then activates it with accepted MLS Genesis.
        const realmId = await alicePage.createRealm({
          title: `Encrypted XM Kanban ${stamp}`,
          discoverability: "listed",
          joinRule: "invite",
          historyAccess: fault === "late-join-full-history" ? "all_history_for_current_members" : "since_join",
          mlsActivated: true,
        });
        // First MLS use can require the already confirmed account Recovery
        // Key to seal its new checkpoint secret. Complete the real backup,
        // rather than hiding a modal or treating an optimistic Realm as ready.
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
        let prejoinBoard: string | undefined;
        if (lateJoin) {
          prejoinBoard = await buildEncryptedBoardListCard(alicePage.page, realmId, boardTitle, listTitle, aliceCard);
          await addBoardList(alicePage.page, `Doing-${stamp}`);
          await expect(alicePage.page.locator(".kanban-column-title").filter({ hasText: `Doing-${stamp}` })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-column").filter({ hasText: listTitle }).locator(".board-column-header-actions .badge")).toHaveText("1");
        }
        if (fault === "history-after-501") {
          const receipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.space.create" && event.payload?.object?.kind === "board";
          }, { timeout: 120_000 });
          const listReceipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.space.create" && event.payload?.object?.kind === "list";
          }, { timeout: 120_000 });
          const boardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            `Retained board ${stamp}`, `Retained list ${stamp}`, "unused", false);
          await expect(alicePage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeEnabled();
          const response = await receipt;
          const event = response.request().postDataJSON().event as Record<string, unknown>;
          const outcome = await response.json();
          assertAuthoritySubmitOutcome(outcome, event, "pre-join retained Board");
          expect(retypeEventDerivedId(String(event.event_id), "space")).toBe(boardId);
          const listResponse = await listReceipt;
          const listEvent = listResponse.request().postDataJSON().event as Record<string, unknown>;
          assertAuthoritySubmitOutcome(await listResponse.json(), listEvent, "pre-join retained List");
          const listId = retypeEventDerivedId(String(listEvent.event_id), "space");
          expect(listId).toMatch(/^ak:space:/);
          await expect(alicePage.page.getByRole("button", { name: `Retained list ${stamp} (${listId})`, exact: true })).toBeVisible();
          retainedBoard = { boardId, listId: listId!, eventId: String(event.event_id), streamPosition: Number(outcome.commit.stream_position) };
          const preJoin = await seedKanbanHistory(request,
            { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          preJoinPosition = preJoin.last_seed_position;
          expect(preJoinPosition).toBeGreaterThan(500);
          await testInfo.attach("kanban-501-before-membership.json", {
            contentType: "application/json", body: JSON.stringify(preJoin) });
        }
        // Authenticate the reader after seeding. Recovery approval requires
        // recent browser authentication, even with an active SessionGrant.
        const bobSession = await createDpopUserSession(request, "xmenc-bob");
        if (!bobSession) throw new Error("Bob requires a real Coauth DPoP session");
        const bob = bobSession.user;
        let readerSession = bobSession;
        await grantInviteConsentArkret(
          request,
          bobSession.grantJwt,
          bob,
          alice.id,
        );

        // 2) Invite Bob before his browser has completed the founding-device
        // bootstrap or published a KeyPackage. The invite must persist even
        // though immediate MLS admission is deferred.
        // Bob has not published a receive policy yet. His deliberately shared
        // locator supplies the high-trust introduction the default requires;
        // a bare address would correctly enter quarantine even with consent.
        const bobLocatorToken = await issueInviteLocatorToken(request, bobSession.grantJwt);
        const inviteStatus = await alicePage.inviteFromAdmin(
          realmId,
          bob.id,
          bob.id,
          { token: bobLocatorToken },
        );
        expect(
          inviteStatus,
          "the Realm invite must persist while Bob has no claimable KeyPackage",
        ).toContain("invited");
        expect(inviteStatus).not.toContain("MLS Welcome queued");

        // Bob now completes the atomic PCR create + founding-device authorization.
        // This publishes his real event-signer KeyPackage after the invite already
        // exists, exercising the deferred Welcome reconciliation path.
        let bobPrejoinOriginalReads = 0;
        const observeBob = async (page: Page) => {
            costs.push({ reader: "bob", cost: observeRequestCost(page) });
            // A since-join member recovers from signed current and its Welcome,
            // not the creator's position-zero original. Observe the real scan
            // without intercepting or replacing any authority response.
            page.on("request", request => {
              if (request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/streams/scan") return;
              const body = request.postDataJSON();
              if (body?.stream_ref?.kind === "realm"
                  && body.stream_ref.realm_id === realmId
                  && body.before_position === 1 && body.limit === 1) {
                bobPrejoinOriginalReads += 1;
              }
            });
          };
        const bobFlow = await openDpopUserPageFromSession(browser, bobSession,
          { persistentUserDataDir: readerProfile, beforeNavigate: observeBob });
        expect(bobFlow).toBeTruthy();
        bobPage = bobFlow!.page;
        await bobPage.completeRecoveryKeySetupIfPrompted();
        await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(bobSession.recoveryKey), "Bob retains his confirmed account Recovery Key").toBe(true);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);

        // 3) Bob JOINS before any board content exists. This matters twice over:
        //    under history_access=since_join, coland crops pre-join events from
        //    bob's view; and under MLS forward secrecy, bob has no key for epochs
        //    that predate his membership. So content alice creates AFTER this point
        //    is the content bob can legitimately both see and decrypt. (Pre-join
        //    history sharing is a separate, optional capability — not the core
        //    cross-member collaboration path this test exercises.)
        if (fault === "commit-response-lost" || fault === "welcome-before-durable" || fault === "welcome-response-lost" || fault === "retryable-unavailable") {
          outboundFault = await installMlsOutboundFault(alicePage.page, realmId, fault);
        }
        if (holdPrivateState) {
          await bobPage.page.route(privateClaimResolve, async (route) => {
            if (holdPrivateState && route.request().method() === "POST") {
              privateReadCuts += 1;
              await route.abort("failed");
            } else {
              await route.continue();
            }
          });
          privateClaimRouteOwner = bobPage.page;
        }
        let membershipPosition: number | undefined;
        if (requestCase || fault === "history-after-501") {
          historyStage = "private-membership";
          const admission = await acceptPrivateRealmInvitation(alicePage, bobPage, realmId);
          membershipPosition = admission.stream_position;
          if (fault === "history-after-501") {
            expect(admission.stream_position).toBeGreaterThan(preJoinPosition);
            await testInfo.attach("kanban-after-501-membership-commit.json", {
              contentType: "application/json", body: JSON.stringify(admission) });
          }
        } else {
          await acceptPrivateRealmInvitation(alicePage, bobPage, realmId);
        }
        if (outboundFault) {
          await outboundFault.waitForCut();
          if (fault === "retryable-unavailable") await alicePage.page.waitForTimeout(1_500);
          // Destroy the sender's wasm runtime while the real transport remains
          // cut. Recovery must reload the original durable saga and signed IDs.
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await outboundFault.restore();
        }
        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
        } else if (holdPrivateState) {
          await openTimelineDuringClaimCut(bobPage, realmId);
        } else {
          await bobPage.gotoTimelineRealm(realmId);
        }
        await waitForMlsCommit(request, realmId, bob.id, currentAliceGrant, 1, membershipPosition);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await bobPage.completeRecoveryKeySetupIfPrompted();

        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
          const column = bobPage.page.locator(".kanban-column").filter({ has: bobPage.page.locator(".kanban-column-title", { hasText: listTitle }) });
          const cards = column.locator(".kanban-card");
          const counter = column.locator(".board-column-header-actions .badge");
          const baseline = fault === "late-join-full-history" ? 1 : 0;
          await expect(column).toBeVisible({ timeout: 120_000 });
          const second = bobPage.page.locator(".kanban-column").filter({ hasText: `Doing-${stamp}` });
          await expect(second.locator(".board-column-header-actions .badge")).toHaveText("0");
          await expect(cards).toHaveCount(baseline, { timeout: 120_000 });
          await expect(counter).toHaveText(String(baseline));
          if (baseline) await expect(cards).toHaveText(new RegExp(aliceCard), { timeout: 120_000 });
          await stepShot(bobPage.page, testInfo, "bob-after-late-join");

          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.strand.create", "ak.strand.move"],
          });
          const endpoint = "**/_arkret/self/events";
          let release!: () => void;
          const gate = new Promise<void>(resolve => { release = resolve; });
          let held = false;
          await bobPage.page.route(endpoint, async route => {
            const req = route.request();
            if (req.method() === "POST" && decodeIngressEvents(req.postData()).some(event => event.kind === "ak.strand.create")) {
              held = true;
              await gate;
            }
            await route.continue();
          });
          try {
            await submitBoardCardDraft(column, bobCard);
            await expect.poll(() => held, { timeout: 45_000 }).toBe(true);
            await expect(cards.filter({ hasText: bobCard })).toHaveClass(/\bis-draft\b/);
            await expect(cards).toHaveCount(baseline + 1);
            await expect(counter).toHaveText(String(baseline + 1));
            await stepShot(bobPage.page, testInfo, "bob-card-awaiting-sync");
          } finally {
            release();
          }
          await expect(cards.filter({ hasText: bobCard })).not.toHaveClass(/\bis-draft\b/, { timeout: 120_000 });
          await expect(cards).toHaveCount(baseline + 1);
          await expect(counter).toHaveText(String(baseline + 1));
          await bobPage.page.unroute(endpoint);
          return;
        }

        // 4) Alice builds the board + encrypted card AFTER bob is a member, so it is
        //    post-join shared content for bob.
        if (fault === "history-after-501") {
          // Keep the reader offline through the whole seed and Card creation.
          // Restart this exact device with its own durable provider state.
          // Account recovery cannot recreate discarded endpoint MLS secrets
          // or give a newly admitted endpoint an earlier epoch (§10.2).
          await bobPage.gotoTimelineRealm(realmId);
          await expect(bobPage.page.locator(".realm-header .realm-encryption-indicator"))
            .toHaveClass(/security-state-badge--encrypted/);
          await bobPage.page.locator(".chat-input").fill("History checkpoint readiness");
          await expect(bobPage.page.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
          await bobPage.page.locator(".chat-input").fill("");
          readerSession = { ...bobSession, ...await bobPage.currentSessionGrantOptions() };
          await bobPage.close();
          bobPage = undefined;
          historyStage = "seed";
          const proof = await seedKanbanHistory(request, { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          await testInfo.attach("kanban-501-real-history-seed.json", {
            contentType: "application/json", body: JSON.stringify(proof) });
          historyStage = "create-board-list-card";
        }
        let latestCardEventId: string | undefined;
        let historyTailAfterPosition: number | null = null;
        const observeCard = (request: import("@playwright/test").Request) => {
          if (!(fault === "history-after-501" || requestCase || holdPrivateState) || request.method() !== "POST"
              || new URL(request.url()).pathname !== "/_arkret/self/events") return;
          const event = request.postDataJSON()?.event;
          if (eventIsInRealm(event, realmId) && event?.kind === "ak.strand.create"
              && event.payload?.object?.tracks?.synthesis?.profile === "kanban_card") {
            expect(latestCardEventId === undefined || latestCardEventId === event.event_id).toBe(true);
            latestCardEventId = event.event_id;
          }
        };
        alicePage.page.on("request", observeCard);
        if (fault === "card-before-send" || fault === "card-create-response-lost" || fault === "card-move-response-lost") {
          cardFault = await installCardPlacementFault(alicePage.page, realmId, fault, aliceCard);
        }
        const boardId = await buildEncryptedBoardListCard(
          alicePage.page,
          realmId,
          boardTitle,
          listTitle,
          aliceCard,
          true,
          undefined,
          cardFault ? async () => {
            const proof = await cardFault!.restartAtCut(profile ? async installObserver => {
              const resumed = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
              await alicePage.close();
              alicePage = await openUserPage(browser, alice, {
                ...canonicalSessionOptions(resumed),
                persistentUserDataDir: profile,
                resumePersistentProfile: true,
                beforeNavigate: async page => {
                  await observeAlice(page);
                  installObserver(page);
                },
              });
              return alicePage.page;
            } : undefined);
            expect(proof.browser_process_restarted).toBe(true);
            await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
            await testInfo.attach("card-placement-runtime-cut.json", { contentType: "application/json", body: JSON.stringify(proof) });
            return alicePage.page;
          } : undefined,
        );
        alicePage.page.off("request", observeCard);
        if (fault === "history-after-501") {
          historyStage = "capture-card-event";
          expect(typeof latestCardEventId).toBe("string");
          const writer = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
          for (const [name, reader] of [["alice", writer], ["bob", readerSession]] as const) {
            historyStage = `${name}-history-tail`;
            const proof = await proveKanbanHistoryTail(request, reader, realmId, latestCardEventId!,
              name === "bob" ? retainedBoard : undefined);
            if (name === "bob") historyTailAfterPosition = proof.next_page_after_position;
            await testInfo.attach(`kanban-history-tail-${name}.json`, {
              contentType: "application/json", body: JSON.stringify(proof) });
          }
          historyStage = "write-encrypted-description";
        }
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-exact-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
        await addEncryptedDescription(
          alicePage.page,
          aliceCard,
          aliceDescription,
        );
        if (fault === "history-after-501") {
          historyStage = "open-cold-reader";
          const fresh = await openDpopUserPageFromSession(browser, readerSession,
            { persistentUserDataDir: readerProfile, resumePersistentProfile: true,
              beforeNavigate: observeBob });
          expect(fresh).toBeTruthy();
          bobPage = fresh!.page;
          await bobPage.completeRecoveryKeySetupIfPrompted();
          await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
          expect(retainedBoard).toBeTruthy();
          historyStage = "verify-retained-board";
          await bobPage.page.goto(`/kanban/${realmId}/board/${retainedBoard!.boardId}`, { waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".kanban-column")).toHaveCount(1);
          // Opening a local draft is not a capability. Prove the authority
          // boundary with a real, valid signed create before any write grant.
          await expect(bobPage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeVisible();
          const beforeDeniedCreate = await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId);
          const deniedCreatedAt = new Date().toISOString();
          const deniedCreate = signedEventEnvelope({ actorId: bob.id, realmId,
            kind: "ak.strand.create", createdAt: deniedCreatedAt,
            payload: { object: { schema: "ak.schema.strand.v1", realm_id: realmId,
              tracks: { discussion: { enabled: true, primary: true, profile: "discussion" } },
              created_by: accountActorId(bob.id), created_at: deniedCreatedAt } },
          });
          const submitUrl = `${colandBaseUrl()}/_arkret/self/events`;
          const denied = await request.post(submitUrl, {
            headers: { ...authHeaders(await bobPage!.currentSessionGrant(), "POST", submitUrl), "content-type": "application/json" },
            data: canonicalJson({ event: deniedCreate }),
          });
          expect(denied.status(), "membership alone must not authorize Strand creation").toBe(403);
          expect(wireErrCode(await denied.json())).toBe("capability_denied");
          expect(await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId),
            "the denied signed create must leave the governing stream unchanged").toEqual(beforeDeniedCreate);
          // Space current retains structural identity and encrypted metadata.
          // history-visibility §4 gives a new member no pre-join MLS secrets;
          // realm-and-space §3.2.1 forbids a plaintext title mirror.
          const retainedList = bobPage.page.locator(".kanban-column-title")
            .and(bobPage.page.getByRole("button", { name: `Retained list ${stamp} (${retainedBoard!.listId})`, exact: true }));
          await expect(retainedList).toHaveCount(1, { timeout: 120_000 });
          await expect(retainedList).toBeVisible();
          await testInfo.attach("kanban-history-fresh-reader.json", { contentType: "application/json",
            body: JSON.stringify({ reader_closed_before_seed: true, original_device_restarted_after_card_commit: true,
              own_durable_mls_provider_retained: true, send_gate_ready_before_seed: true,
              unauthorized_signed_create_rejected_without_commit: true,
              no_product_current_or_history_cache_copied: true,
              pre_join_board_and_list_retained_by_current: true, pre_join_board_id: retainedBoard!.boardId }) });
        }
        if (!bobPage) throw new Error("reader did not open after encrypted Card creation");
        historyStage = "verify-delivery-and-decrypt";
        await stepShot(alicePage.page, testInfo, "A-alice-encrypted-card");

        // 4b) Cross-member DELIVERY gate (isolates coland delivery from inkson
        //     projection): coland MUST surface alice's post-join board Space create
        //     on bob's own realm events feed — the same feed the kanban backfill
        //     ingests. If the board id is absent here, the bug is coland-side
        //     Space delivery/visibility; if present but the board never appears in
        //     bob's UI below, the bug is inkson's board projection.
        await expect
          .poll(
            async () => {
              const url = `${colandBaseUrl()}/_arkret/self/streams/scan`;
              const resp = await request.fetch(url, {
                method: "POST",
                data: canonicalJson({
                  stream_ref: { kind: "realm", realm_id: realmId },
                  after_position: historyTailAfterPosition,
                  limit: 500,
                }),
                headers: {
                  "content-type": "application/json",
                  ...selfPathGrantHeaders({
                    deviceKey: bobSession.deviceKey,
                    grantJwt: await bobPage!.currentSessionGrant(),
                    method: "POST",
                    url,
                  }),
                },
              });
              if (resp.status() !== 200) return `status ${resp.status()}`;
              return JSON.stringify(await resp.json());
            },
            {
              timeout: 60_000,
              intervals: [1_000, 2_000, 5_000],
              message: `coland never delivered alice's board Space (${boardId}) to bob's realm events feed — cross-member Space delivery/visibility gap (not a inkson projection issue)`,
            },
          )
          .toContain(boardId);

        // 5) THE CORE ASSERTION: bob opens the board and decrypts alice's private
        //    card content.
        const firstReaderCost = costs.filter(entry => entry.reader === "bob").at(-1)!.cost;
        const firstBoardStart = firstReaderCost.mark();
        if (!holdPrivateState) {
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
        } else {
          // The authorized metadata grant may arrive before the menu opens.
          // Check the exact board selection using its verified title below.
          await bobPage.page.goto(`/kanban/${realmId}/board/${boardId}`, { waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
          await dismissRecoveryNags(bobPage);
          await expect.poll(() => privateReadCuts, { timeout: 90_000 }).toBeGreaterThan(0);
          // The cut withholds the Welcome claim, not independently authorized
          // history DEKs. content-history §4 allows exact metadata readback
          // without installing MLS private state or enabling fresh writes.
          const committedList = bobPage.page.locator(".kanban-column");
          await expect(committedList).toHaveCount(1, { timeout: 90_000 });
          await expect(committedList).toBeVisible({ timeout: 90_000 });
          const acceptedStructure = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
          expect(acceptedStructure.truncated).toBe(false);
          const acceptedLists = acceptedStructure.events.filter(event => {
            const object = (event.payload as { object?: { kind?: string; parent_space_id?: string } } | undefined)?.object;
            return event.kind === "ak.space.create" && object?.kind === "list" && object.parent_space_id === boardId;
          });
          expect(acceptedLists).toHaveLength(1);
          const listSpaceId = sdkEventDerivedObjectId(acceptedLists[0]);
          expect(listSpaceId).toMatch(/^ak:space:/);
          expect(decodeURIComponent(new URL(bobPage.page.url()).pathname)).toBe(`/kanban/${realmId}/board/${boardId}`);
          let historyProof: ReturnType<typeof contentHistoryProof>;
          const historyDeadline = Date.now() + 90_000;
          await expect.poll(async () => {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            const source = scan.events.find(event => event.kind === "ak.space.create"
              && sdkEventDerivedObjectId(event) === boardId);
            if (!source) return false;
            historyProof = contentHistoryProof(scan, {
              realmId, sourceEventId: String(source.event_id), sourceKind: "ak.space.create", issuerActor: accountActorId(alice.id),
              recipientActor: accountActorId(bob.id), recipientDeviceId: bob.deviceId,
            });
            return !!historyProof;
          }, { timeout: Math.max(1, historyDeadline - Date.now()),
            message: "an accepted exact Board metadata grant remains readable while the Welcome claim is cut" }).toBe(true);
          const { source, request: originalRequest, grant } = historyProof!;
          expect(canonicalJson(source).includes(boardTitle), "the original Board wire never contains its private title").toBe(false);
          // The selected Board name lives in the Realm header. The panel only
          // renders the grid and may legitimately have no readable List or Card.
          const selectedBoard = bobPage.page.locator(".realm-context-bar .realm-content-selected-name");
          await expect(selectedBoard).toBeVisible({ timeout: Math.max(1, historyDeadline - Date.now()) });
          await expect(selectedBoard).toHaveText(boardTitle, { timeout: Math.max(1, historyDeadline - Date.now()) });
          // A Board key never authorizes another object. If later metadata is
          // already visible, require its own exact accepted grant immediately;
          // do not wait for a future grant to excuse an unauthorized disclosure.
          const panel = bobPage.page.locator(".kanban-panel");
          const listVisible = await committedList.evaluate((node, title) => node.textContent?.includes(title) === true, listTitle);
          const cardVisible = await panel.evaluate((node, title) => node.textContent?.includes(title) === true, aliceCard);
          if (listVisible || cardVisible) {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            for (const item of [
              { visible: listVisible, eventId: acceptedLists[0]!.event_id, kind: "ak.space.create" as const },
              { visible: cardVisible, eventId: latestCardEventId, kind: "ak.strand.create" as const },
            ]) {
              if (!item.visible) continue;
              expect(typeof item.eventId === "string", "visible metadata must retain its original source").toBe(true);
              const proof = contentHistoryProof(scan, {
                realmId, sourceEventId: String(item.eventId), sourceKind: item.kind,
                issuerActor: accountActorId(alice.id), recipientActor: accountActorId(bob.id),
                recipientDeviceId: bob.deviceId,
                currentListSpaceId: item.kind === "ak.space.create" ? listSpaceId : undefined,
              });
              expect(!!proof, "no private List or Card metadata without its own exact accepted grant").toBe(true);
            }
          }
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await expect(committedList.locator(".add-card-button")).toBeDisabled();
          await testInfo.attach("private-welcome-history-key-cut.json", { contentType: "application/json",
            body: JSON.stringify({ request_event_id: originalRequest.event_id,
              grant_event_id: grant.event_id, source_event_id: source.event_id,
              content_path: "/payload/object/encrypted_metadata", exact_request_binding: true,
              board_metadata_decrypted: true, private_claim_still_cut: holdPrivateState,
              fresh_card_write_disabled: true }) });
          // Public history readiness is independent of this device's private
          // checkpoint. A nonempty draft must stay blocked across that boundary.
          const cutsBeforeChat = privateReadCuts;
          await bobPage.gotoTimelineRealm(realmId);
          await expect.poll(() => privateReadCuts, { timeout: 90_000 }).toBeGreaterThan(cutsBeforeChat);
          const warning = bobPage.page.locator(".chat-panel .epoch-update-required-banner");
          const draft = bobPage.page.locator(".chat-input");
          const send = bobPage.page.locator(".send-chat-button");
          await expect(warning).toBeVisible();
          await draft.fill("Private checkpoint readiness");
          await expect(send).toBeDisabled();
          holdPrivateState = false;
          await bobPage.page.unroute(privateClaimResolve);
          privateClaimRouteOwner = undefined;
          await expect(send).toBeEnabled({ timeout: 120_000 });
          await expect(warning).toBeHidden();
          await draft.fill("");
          await expect(bobPage.page.locator(".chat-panel")).toHaveClass(/\binitial-sync-complete\b/, { timeout: 120_000 });
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
        }
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await testInfo.attach("kanban-first-reader-display-cost.json", { contentType: "application/json",
          body: JSON.stringify({ first_board_decrypt_ms: firstReaderCost.mark() - firstBoardStart,
            browser: await firstReaderCost.snapshot(firstBoardStart) }) });
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "B-bob-decrypted-card");

        // 5) Reload survival: the decrypted card must not flash-then-vanish when
        //    the live refresh clobbers the bootstrap backfill.
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await readyReaderBoard(bobPage, boardId, boardTitle);
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "C-bob-card-survives-reload");
        expect(bobPrejoinOriginalReads,
          "late-member decrypt and reload must not depend on the prejoin founding original (Inkson #37)")
          .toBe(0);

        if (fault === "calendar-location") {
          const location = `Private community entrance ${stamp}`;
          const openCalendar = async (reader: JointUserPage) => {
            await dismissRecoveryNags(reader);
            await reader.page.locator(".kanban-card").filter({hasText: aliceCard}).first().click();
            const detail = reader.page.locator(".card-detail-modal");
            await expect(detail).toBeVisible();
            return detail.locator(".card-detail-calendar");
          };
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const creatorCalendar = await openCalendar(alicePage);
          await creatorCalendar.locator("button.card-detail-calendar-edit").click();
          const editor = alicePage.page.locator(".card-detail-calendar-editor-dialog");
          await expect(editor).toBeVisible();
          await editor.locator(".card-detail-calendar-start-input input").fill("2026-10-31T13:20:00");
          await editor.locator(".card-detail-calendar-end-input input").fill("2026-10-31T16:30:00");
          await editor.locator(".card-detail-calendar-timezone-input input").fill("Asia/Shanghai");
          await editor.locator(".card-detail-calendar-location-input input").fill(location);
          const write = alicePage.page.waitForResponse(response => {
            if (response.request().method() !== "POST" ||
                new URL(response.url()).pathname !== "/_arkret/self/events") return false;
            const event = response.request().postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.strand.update";
          }, {timeout: 120_000});
          await editor.locator(".card-detail-save-button").click();
          const response = await write;
          expect(response.status(), await response.text()).toBeLessThan(400);
          expect(response.request().postData()).not.toContain(location);
          await expect(creatorCalendar).toContainText(location, {timeout: 90_000});
          const memberCalendar = await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await bobPage.page.reload({waitUntil: "domcontentloaded"});
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription, location]);
          expect(bobPrejoinOriginalReads).toBe(0);
          await stepShot(bobPage.page, testInfo, "C-member-decrypted-calendar-location-after-reload");
          await bobPage.page.locator(".card-detail-close-button").click();
          await alicePage.page.locator(".card-detail-close-button").click();
        }

        if (fault === "late-transition-tail") {
          const carolSession = await createDpopUserSession(request, "xmenc-carol");
          expect(carolSession).toBeTruthy();
          const carol = carolSession!.user;
          await grantInviteConsentArkret(request, carolSession!.grantJwt, carol, alice.id);
          const locator = await issueInviteLocatorToken(request, carolSession!.grantJwt);
          expect(await alicePage.inviteFromAdmin(realmId, carol.id, carol.id, { token: locator })).toContain("invited");
          const flow = await openDpopUserPageFromSession(browser, carolSession!);
          expect(flow).toBeTruthy();
          carolPage = flow!.page;
          await carolPage.gotoHome();
          await carolPage.completeRecoveryKeySetupIfPrompted();
          await carolPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await acceptPrivateRealmInvitation(alicePage, carolPage, realmId);
          await waitForMlsCommit(request, realmId, carol.id, currentAliceGrant, 2);
          await carolPage.gotoTimelineRealm(realmId);
          // Bob was not a new recipient of this Welcome. His durable epoch-one
          // group must apply the accepted tail, rather than borrow Carol's secret.
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await stepShot(bobPage.page, testInfo, "C2-bob-after-next-accepted-commit");
        }

        // Joining grants visibility, not collaboration authority. The owner
        // explicitly permits card creation/placement and Description editing;
        // the field constraint does not grant Synthesis or metadata editing.
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.create", "ak.strand.move"],
        });
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.update"],
          constraints: [{
            constraint_kind: "field_access",
            effect: "allow",
            allowed_write_fields: ["content", "encrypted_content"],
          }],
        });

        if (!fault || fault === "late-transition-tail" || cardFault) {
          // Both members must be able to edit the same accepted encrypted
          // Strand, rather than merely decrypt each other's own cards.
          await addEncryptedDescription(bobPage.page, aliceCard, bobEditOfAliceCard);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
        }

        // 6) Reverse direction: bob adds his own card; it must project back to
        //    alice (the admission fork historically broke BOTH directions).
        const bobColumn = bobPage.page
          .locator(".kanban-column")
          .filter({ hasText: listTitle })
          .first();
        await submitBoardCardDraft(bobColumn, bobCard);
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).toBeVisible({
          timeout: 45_000,
        });
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).not.toHaveClass(/(?:^|\s)is-draft(?:\s|$)/, { timeout: 120_000 });
        await addEncryptedDescription(bobPage.page, bobCard, bobDescription);

        await openReaderBoard(alicePage, realmId, boardId, boardTitle);
        await expect(
          alicePage.page.locator(".kanban-card").filter({ hasText: bobCard }),
          "bob's card must project back to alice (reverse cross-member sync)",
        ).toBeVisible({ timeout: 90_000 });
        await expect(
          alicePage.page
            .locator(".board-card-redacted")
            .filter({ hasText: bobCard }),
        ).toHaveCount(0);
        await assertCardDecrypts(alicePage, bobCard, bobDescription);
        await assertE2eeStorageIsHardened(alicePage.page, [bobDescription]);
        await stepShot(alicePage.page, testInfo, "D-alice-sees-bob-card");

        if (!fault || cardFault) {
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, bobCard, bobDescription);
          await addEncryptedDescription(alicePage.page, bobCard, aliceEditOfBobCard);
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, bobCard, aliceEditOfBobCard);
        }

        // 7) Raw wire stays ciphertext for the private body: the encrypted realm
        //    must never expose alice's description verbatim in the event log.
        const rawEventsUrl = `${colandBaseUrl()}/_arkret/self/streams/scan`;
        const rawEvents = await request.fetch(rawEventsUrl, {
          method: "POST",
          data: canonicalJson({
            stream_ref: { kind: "realm", realm_id: realmId },
            after_position: historyTailAfterPosition,
            limit: 200,
          }),
          headers: {
            "content-type": "application/json",
            ...selfPathGrantHeaders({
              deviceKey: aliceSession.deviceKey,
              grantJwt: await currentAliceGrant(),
              method: "POST",
              url: rawEventsUrl,
            }),
          },
        });
        expect(rawEvents.status()).toBe(200);
        const rawEventBody = JSON.stringify(await rawEvents.json());
        expect(rawEventBody).not.toContain(aliceDescription);
        expect(rawEventBody).not.toContain(bobDescription);
        expect(rawEventBody).not.toContain(bobEditOfAliceCard);
        expect(rawEventBody).not.toContain(aliceEditOfBobCard);
        if (fault === "station-restart") {
          const proof = await restartRunnerStation(request);
          await testInfo.attach("kanban-station-process-restart.json", { contentType: "application/json", body: JSON.stringify(proof) });
          for (const reader of [alicePage, bobPage]) {
            await reader.page.reload({ waitUntil: "domcontentloaded" });
            await readyReaderBoard(reader, boardId, boardTitle);
            await assertCardDecrypts(reader, aliceCard, aliceDescription);
            await assertCardDecrypts(reader, bobCard, bobDescription);
          }
        }
        if (fault === "member-leave" || fault === "member-revoke") {
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard }).first().click();
          await bobPage.page.locator(".card-detail-tab-description").click();
          await expect(bobPage.page.locator(".card-description-panel")).toContainText(aliceDescription);
          const event = signedEventEnvelope({
            actorId: fault === "member-leave" ? bob.id : alice.id,
            realmId,
            kind: "ak.member.state",
            payload: { realm_id: realmId, member_actor_id: { kind: "account", account_id: bobSession.accountId },
              membership: fault === "member-leave" ? "leave" : "ban",
              reason: "kanban_access_revocation" },
          });
          const outcome = await submitSignedEventApi(request,
            fault === "member-leave" ? await bobPage!.currentSessionGrant() : await currentAliceGrant(),
            event, { context: `real kanban ${fault}` });
          assertAuthoritySubmitOutcome(outcome, event, `real kanban ${fault}`);
          const terminalCommit = outcome.commit as Record<string, unknown>;
          expect(typeof terminalCommit.commit_id).toBe("string");
          const assertClosed = async () => {
            await expect(bobPage!.page.getByText(aliceDescription, { exact: false })).toHaveCount(0, { timeout: 90_000 });
            await expect(bobPage!.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(0);
            await expect(bobPage!.page.locator('.kanban-panel .add-card-button:enabled')).toHaveCount(0);
          };
          await assertClosed();
          await bobPage.page.addInitScript(({ description, title }) => {
            const probe = { private_content_observed: false, enabled_write_observed: false };
            (window as unknown as { __cotestRevocationProbe: typeof probe }).__cotestRevocationProbe = probe;
            const check = () => {
              if (document.body?.innerText.includes(description)
                  || Array.from(document.querySelectorAll('.kanban-card')).some(card => card.textContent?.includes(title))) {
                probe.private_content_observed = true;
              }
              if (document.querySelector('.kanban-panel .add-card-button:enabled')) {
                probe.enabled_write_observed = true;
              }
            };
            new MutationObserver(check).observe(document, { childList: true, subtree: true, characterData: true,
              attributes: true, attributeFilter: ["disabled"] });
            check();
          }, { description: aliceDescription, title: aliceCard });
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".shell.app")).toBeVisible({ timeout: 90_000 });
          await bobPage.page.waitForTimeout(5_000);
          await assertClosed();
          const cold = await bobPage.page.evaluate(() =>
            (window as unknown as { __cotestRevocationProbe: {
              private_content_observed: boolean; enabled_write_observed: boolean } }).__cotestRevocationProbe);
          expect(cold.private_content_observed).toBe(false);
          expect(cold.enabled_write_observed).toBe(false);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          await testInfo.attach("kanban-membership-terminal-ui.json", { contentType: "application/json",
            body: JSON.stringify({ fault, event_id: event.event_id, commit_id: terminalCommit.commit_id,
              open_detail_invalidated: true, reload_remains_closed: true,
              cold_start_probe: cold, remaining_member_still_decrypts: true }) });
        }
        if (requestCase) {
          // The ordinary two-member recovery keeps its 10-minute ceiling.
          // The subsequent workload has 40 real writes and 21 board switches.
          testInfo.setTimeout(testInfo.timeout + 480_000);
          const cost = costs.find(entry => entry.reader === "alice")!.cost;
          const lists = (snapshot: Awaited<ReturnType<typeof cost.snapshot>>) => snapshot.http.filter(row =>
            /\/_arkret\/self\/realms\/[^/]+\/(spaces|strands)$/.test(row.path));
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          if (fault === "requests-websocket") {
            await expect.poll(() => cost.boardReadsIdleFor(2_000), {
              timeout: 30_000, message: "initial Board inventory and historical proof reads must settle before replay",
            }).toBe(true);
          }
          const first = await cost.snapshot();
          await testInfo.attach("kanban-request-first.json", { contentType: "application/json", body: JSON.stringify(first) });
          if (fault === "requests-websocket") {
            expect(subscriptionCut!.proof().real_websocket_costs.some(socket => socket.opened_channels.some(channel =>
              channel.operation_id === "ak.self.account.stream.subscribe.v1"))).toBe(true);
            const steadyStart = cost.mark("same-cut");
            // A real holder preference update wakes the Account channel while
            // leaving the Board's accepted Realm cut unchanged.
            const preference = prepareHolderPreferenceReset(request, aliceSession, currentAliceGrant);
            await subscriptionCut!.repeatSameCut(preference.eventId, preference.submit);
            await alicePage.page.waitForTimeout(2_000);
            const steady = await cost.snapshot(steadyStart);
            await testInfo.attach("kanban-request-same-cut-20.json", { contentType: "application/json", body: JSON.stringify(steady) });
            expect(lists(steady)).toHaveLength(0);
            expect(steady.http.filter(row => row.path === "/_arkret/self/streams/scan")).toHaveLength(0);
          } else {
            expect(subscriptionCut!.proof().rejected_real_connections).toBeGreaterThan(0);
            expect(first.http.some(row => isHttpSubscriptionPath(row.path))).toBe(true);
            expect((await subscriptionCut!.httpProof())?.successful ?? 0).toBeGreaterThan(0);
          }
          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.message.create"],
          });
          const ordinaryStart = cost.mark("ordinary-messages");
          const ordinary: string[] = [];
          let ordinaryCommit = "";
          let ordinaryHead: CommitStreamHead | undefined;
          await bobPage.gotoTimelineRealm(realmId);
          for (let index = 0; index < 20; index += 1) {
            const receipt = bobPage.page.waitForResponse(response => {
              const request = response.request();
              if (response.status() >= 300 || request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
              const event = request.postDataJSON()?.event;
              return eventIsInRealm(event, realmId) && event?.kind === "ak.message.create";
            }, { timeout: 90_000 });
            const [response] = await Promise.all([
              receipt,
              bobPage.sendTimelineMessage(realmId, `Net ordinary ${stamp}/${index}`),
            ]);
            const event = response.request().postDataJSON().event as Record<string, unknown>;
            const outcome = await response.json();
            assertAuthoritySubmitOutcome(outcome, event, `ordinary message ${index + 1}/20`);
            ordinary.push(String(event.event_id)); ordinaryCommit = String(outcome.commit.commit_id);
            ordinaryHead = { stream_ref: outcome.commit.stream_ref,
              stream_position: outcome.commit.stream_position, commit_id: outcome.commit.commit_id };
          }
          expect(new Set(ordinary).size).toBe(20);
          await testInfo.attach("kanban-request-ordinary-accepted-cut.json", {
            contentType: "application/json",
            body: JSON.stringify({ accepted_count: ordinary.length,
              final_event_id: ordinary.at(-1), final_commit_id: ordinaryCommit }),
          });
          const ordinaryDelivered = await subscriptionCut!.waitForCut(ordinary.at(-1)!, ordinaryCommit);
          await waitForDurableCurrentCut(alicePage.page, ordinaryHead!);
          const ordinaryCost = await cost.snapshot(ordinaryStart);
          expect(lists(ordinaryCost)).toHaveLength(0);
          await testInfo.attach("kanban-request-ordinary-messages-20.json", { contentType: "application/json",
            body: JSON.stringify({ accepted_messages: ordinary, delivered: ordinaryDelivered, browser: ordinaryCost }) });
          expect(typeof latestCardEventId).toBe("string");
          const cardId = retypeEventDerivedId(latestCardEventId!, "strand");
          const changedStart = cost.mark("real-lifecycle");
          const accepted: string[] = [];
          let lastCommitId = "";
          let lifecycleHead: CommitStreamHead | undefined;
          // Twenty real alternating lifecycle changes retain the same Card
          // identity and finish Active; none is a synthetic current response.
          for (let index = 0; index < 20; index += 1) {
            const event = signedEventEnvelope({ actorId: alice.id, realmId,
              kind: index % 2 === 0 ? "ak.strand.archive" : "ak.strand.restore",
              payload: { target_ref: cardId } });
            const outcome = await submitSignedEventApi(request, await currentAliceGrant(), event,
              { context: `kanban real lifecycle change ${index + 1}/20` });
            lastCommitId = String((outcome.commit as Record<string, unknown>).commit_id);
            const commit = outcome.commit as CommitStreamHead;
            lifecycleHead = { stream_ref: commit.stream_ref,
              stream_position: commit.stream_position, commit_id: commit.commit_id };
            accepted.push(String(event.event_id));
          }
          expect(new Set(accepted).size).toBe(20);
          const delivered = await subscriptionCut!.waitForCut(accepted.at(-1)!, lastCommitId);
          await waitForDurableCurrentCut(alicePage.page, lifecycleHead!);
          const deliveredHttpCost = await subscriptionCut!.httpProof();
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const changes = await cost.snapshot(changedStart);
          expect(Object.values(changes.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          expect(lists(changes)).toHaveLength(0);
          await testInfo.attach("kanban-request-real-changes-20.json", { contentType: "application/json", body: JSON.stringify(changes) });
          await testInfo.attach("kanban-request-transport-cut.json", { contentType: "application/json",
            body: JSON.stringify({ ...subscriptionCut!.proof(), accepted_lifecycle_events: accepted,
              delivered, http_stream_cost: deliveredHttpCost, final_original_card_decrypts: true }) });
          const otherCard = `Other board card ${stamp}`;
          const otherBoardTitle = `Other board ${stamp}`;
          const otherBoardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            otherBoardTitle, `Other list ${stamp}`, otherCard);
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          const switchingStart = cost.mark("board-switches");
          for (let index = 0; index < 20; index += 1) {
            await selectBoard(alicePage.page, realmId,
              index % 2 === 0 ? boardId : otherBoardId,
              index % 2 === 0 ? boardTitle : otherBoardTitle);
          }
          await selectBoard(alicePage.page, realmId, boardId, boardTitle);
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: otherCard })).toHaveCount(0);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const switching = await cost.snapshot(switchingStart);
          expect(lists(switching)).toHaveLength(0);
          expect(Object.values(switching.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          await testInfo.attach("kanban-request-rapid-board-switch.json", { contentType: "application/json",
            body: JSON.stringify({ user_board_switches: 21, final_target_content_verified: true,
              switch_elapsed_ms: switching.observed_ms - switchingStart, browser: switching }) });
        }
        outboundFault?.assertExactReplay();
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await expect(bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-final-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
      } catch (error) {
        if (fault === "history-after-501") {
          await testInfo.attach("kanban-history-recovery-stage.json", {
            contentType: "application/json", body: JSON.stringify({ stage: historyStage }),
          });
        }
        const records = await readCreatorRecords(alicePage.page, true).catch(() => []);
        const privateFailure = (detail: unknown) => {
          if (detail === "creator private cache has another Genesis ref") return "cache-genesis-ref";
          if (detail === "creator durable private cache differs from the winning unit") return "cache-private-unit";
          if (detail === "creator durable artifact/private state mismatch") return "artifact-private-mismatch";
          return "other-private-invariant";
        };
        await testInfo.attach("safe-creator-cross-member-failure-coordinates", {
          contentType: "application/json",
          body: JSON.stringify({ fault: fault ?? "ordinary", records: records.map(record => ({
            scope: record.intent.effective_scope, state: record.state,
            quarantineReason: record.diagnostic?.reason_code,
            invariant: record.diagnostic?.invariant,
            privateFailure: record.diagnostic ? privateFailure(record.diagnostic.invariant_detail) : undefined,
            lastState: record.diagnostic?.last_state,
            accepted: record.accepted_genesis?.accepted.event.event_id,
            checkpoints: record.checkpoint_coordinates,
          })) }, null, 2),
        });
        throw error;
      } finally {
        for (const [index, entry] of costs.entries()) {
          try {
            const name = `kanban-browser-cost-${entry.reader}-${index}.json`;
            const file = testInfo.outputPath(name);
            await writeFile(file, JSON.stringify(await entry.cost.snapshot()));
            await testInfo.attach(name, { path: file, contentType: "application/json" });
          } finally {
            entry.cost.dispose();
          }
        }
        holdPrivateState = false;
        if (privateClaimRouteOwner && !privateClaimRouteOwner.isClosed()) {
          await privateClaimRouteOwner.unroute(privateClaimResolve);
        }
        await outboundFault?.dispose();
        await cardFault?.dispose();
        await Promise.allSettled([
          bobPage?.close() ?? Promise.resolve(),
          carolPage?.close() ?? Promise.resolve(),
          alicePage.close(),
        ]);
        if (profile) {
          if (path.dirname(path.resolve(profile)) !== path.resolve(os.tmpdir()) || path.basename(profile) !== profileName) {
            throw new Error("card profile cleanup escaped its task temp directory");
          }
          await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
        if (readerProfile) {
          if (path.dirname(path.resolve(readerProfile)) !== path.resolve(os.tmpdir())
              || path.basename(readerProfile) !== readerProfileName) {
            throw new Error("history reader profile cleanup escaped its task temp directory");
          }
          await rm(readerProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
      }
    });
  }

});
