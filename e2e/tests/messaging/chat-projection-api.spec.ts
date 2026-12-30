// Chat projection contracts. See e2e/scenarios/messaging/chat-projection-api.md.
import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { listRealmEventsViaApi, sendPlaintextMessageViaApi } from "../../helpers/api";
import { createTwoUserMessagingRealm } from "../../helpers/messaging-fixtures";
import {
  accountActorId,
  accountSubscribeRealmFramesApi,
  grantCapabilityEventApi,
  resolveDefaultStrandId,
  signedEventEnvelope,
  submitSignedEventApi,
} from "../../helpers/coland-api";

async function accountSubscribeTimelineEvents(
  request: APIRequestContext,
  token: string,
  realmId: string,
): Promise<Array<Record<string, unknown>>> {
  // account-subscribe-frame.schema.json `account_filter`: an absent or empty
  // `realm_ids` selects no Realm detail, so the Realm bucket is requested
  // explicitly. Its delivered rows are `realm_sync_entry.committed_events[]`
  // (`CommittedEventView`: a StreamCommit plus the exact signed Event, or a
  // withheld marker without Event bytes); a window may span several frames.
  const frames = await accountSubscribeRealmFramesApi(request, token, realmId, {
    filter: { realm_ids: [realmId], max_window_event_count: 100 },
    onRead: async (diagnostic) => {
      await test.info().attach("safe-chat-account-timeline-read", {
        contentType: "application/json", body: JSON.stringify(diagnostic),
      });
    },
  });
  const buckets = frames.flatMap((frame) => {
    if (frame.kind !== "delta") return [];
    const realms = frame.realms_page as
      | Record<string, { committed_events?: Array<{ commit: { signature: unknown }; event?: Record<string, unknown> }> }>
      | undefined;
    const bucket = realms?.[realmId];
    return bucket ? [bucket] : [];
  });
  expect(buckets.length, `sync realm frame for ${realmId}`).toBeGreaterThan(0);
  const rows = buckets.flatMap((bucket) => bucket.committed_events ?? []);
  expect(rows.every((row) => !!row.commit?.signature),
    "the selected Account window must preserve every requested original signature").toBe(true);
  return rows.flatMap((row) => (row.event ? [row.event] : []));
}

test.describe("chat advanced", () => {
  test("API reactions add/remove round-trip as projection events", async ({
    request,
  }) => {
    const fixture = await createChatApiFixture(request, "reaction-api");
    await grantCapabilityEventApi(request, fixture.aliceToken, {
      ownerId: fixture.alice.id,
      realmId: fixture.realmId,
      subjectId: fixture.bob.id,
      actions: ["ak.reaction.add", "ak.reaction.remove"],
    });
    const message = await sendPlaintextMessageViaApi(
      request,
      fixture.aliceToken,
      fixture.realmId,
      `reaction target ${Date.now()}`,
      { actorId: fixture.alice.id },
    );
    const messageRef = message.event_id.replace(/^ak:event:/, "ak:message:");

    await submitSignedEventApi(
      request,
      fixture.bobToken,
      signedEventEnvelope({
        actorId: fixture.bob.id,
        realmId: fixture.realmId,
        kind: "ak.reaction.add",
        payload: {
          target_ref: messageRef,
          key: "+1",
        },
      }),
      { context: "add reaction" },
    );
    await submitSignedEventApi(
      request,
      fixture.bobToken,
      signedEventEnvelope({
        actorId: fixture.bob.id,
        realmId: fixture.realmId,
        kind: "ak.reaction.remove",
        payload: {
          target_ref: messageRef,
          key: "+1",
        },
      }),
      { context: "remove reaction" },
    );

    const events = await listRealmEventsViaApi(
      request,
      fixture.aliceToken,
      fixture.realmId,
    );
    expect(events.map((event) => event.kind)).toEqual(
      expect.arrayContaining(["ak.reaction.add", "ak.reaction.remove"]),
    );
    expect(
      events.find((event) => event.kind === "ak.reaction.add")?.payload,
    ).toMatchObject({
      target_ref: messageRef,
      key: "+1",
    });
  });

  test("API reply messages preserve reply_to and discussion track ordering", async ({
    request,
  }) => {
    const fixture = await createChatApiFixture(request, "reply-api");
    const root = await sendPlaintextMessageViaApi(
      request,
      fixture.aliceToken,
      fixture.realmId,
      `root ${Date.now()}`,
      { actorId: fixture.alice.id },
    );
    const rootMessageRef = root.event_id.replace(/^ak:event:/, "ak:message:");
    const strandId = await resolveDefaultStrandId(
      request,
      fixture.aliceToken,
      fixture.realmId,
    );
    const replyBody = `reply ${Date.now()}`;
    const reply = signedEventEnvelope({
      actorId: fixture.bob.id,
      realmId: fixture.realmId,
      kind: "ak.message.create",
      payload: {
        strand_id: strandId,
        track_name: "discussion",
        reply_to_id: rootMessageRef,
        content: { kind: "ak.content.text", body: replyBody },
      },
    });
    await submitSignedEventApi(request, fixture.bobToken, reply, {
      context: "reply message",
    });

    const events = await listRealmEventsViaApi(
      request,
      fixture.aliceToken,
      fixture.realmId,
      { order: "ascending" },
    );
    const messageEvents = events.filter(
      (event) => event.kind === "ak.message.create",
    );
    expect(messageEvents.map((event) => event.event_id)).toEqual([
      root.event_id,
      reply.event_id,
    ]);
    expect(messageEvents.at(-1)?.payload).toMatchObject({
      reply_to_id: rootMessageRef,
      track_name: "discussion",
    });
  });

  test("API mention payload persists canonical mention metadata", async ({
    request,
  }) => {
    const fixture = await createChatApiFixture(request, "mention-api");
    const strandId = await resolveDefaultStrandId(
      request,
      fixture.aliceToken,
      fixture.realmId,
    );
    const body = `@${fixture.bob.handle.replace(/^@/, "")} review ${Date.now()}`;
    await submitSignedEventApi(
      request,
      fixture.aliceToken,
      signedEventEnvelope({
        actorId: fixture.alice.id,
        realmId: fixture.realmId,
        kind: "ak.message.create",
        payload: {
          strand_id: strandId,
          track_name: "discussion",
          content: {
            kind: "ak.content.text",
            body,
            mentions: [
              {
                kind: "mention",
                subject_account_id: accountActorId(fixture.bob.id).account_id,
              },
            ],
          },
        },
      }),
      { context: "mention message" },
    );

    const events = await listRealmEventsViaApi(
      request,
      fixture.bobToken,
      fixture.realmId,
    );
    const mention = events.find(
      (event) =>
        event.kind === "ak.message.create" &&
        JSON.stringify(event.payload).includes(fixture.bob.id),
    );
    expect(mention?.payload).toMatchObject({
      content: {
        mentions: [
          {
            kind: "mention",
            subject_account_id: accountActorId(fixture.bob.id).account_id,
          },
        ],
      },
    });
    expect(mention?.payload).not.toHaveProperty("mention_routing_hint");
  });

  test("API sync timeline preserves canonical mentions, reactions, and reply events", async ({
    request,
  }) => {
    const fixture = await createChatApiFixture(request, "sync-projection-api");
    await grantCapabilityEventApi(request, fixture.aliceToken, {
      ownerId: fixture.alice.id,
      realmId: fixture.realmId,
      subjectId: fixture.bob.id,
      actions: ["ak.reaction.add", "ak.reaction.remove"],
    });
    const strandId = await resolveDefaultStrandId(
      request,
      fixture.aliceToken,
      fixture.realmId,
    );
    const body = `@${fixture.bob.handle.replace(/^@/, "")} sync projection ${Date.now()}`;
    const root = signedEventEnvelope({
      actorId: fixture.alice.id,
      realmId: fixture.realmId,
      kind: "ak.message.create",
      payload: {
        strand_id: strandId,
        track_name: "discussion",
        content: {
          kind: "ak.content.text",
          body,
          mentions: [
            {
              kind: "mention",
              subject_account_id: accountActorId(fixture.bob.id).account_id,
            },
          ],
        },
      },
    });
    await submitSignedEventApi(request, fixture.aliceToken, root, {
      context: "root mention",
    });
    const rootEventId = String(root.event_id);
    const rootMessageRef = rootEventId.replace(/^ak:event:/, "ak:message:");
    const reply = signedEventEnvelope({
      actorId: fixture.bob.id,
      realmId: fixture.realmId,
      kind: "ak.message.create",
      payload: {
        strand_id: strandId,
        track_name: "discussion",
        reply_to_id: rootMessageRef,
        content: { kind: "ak.content.text", body: `reply ${Date.now()}` },
      },
    });
    await submitSignedEventApi(request, fixture.bobToken, reply, {
      context: "reply message",
    });

    await submitSignedEventApi(
      request,
      fixture.aliceToken,
      signedEventEnvelope({
        actorId: fixture.alice.id,
        realmId: fixture.realmId,
        kind: "ak.reaction.add",
        payload: { target_ref: rootMessageRef, key: "+1" },
      }),
      { context: "alice add reaction" },
    );
    await submitSignedEventApi(
      request,
      fixture.bobToken,
      signedEventEnvelope({
        actorId: fixture.bob.id,
        realmId: fixture.realmId,
        kind: "ak.reaction.add",
        payload: { target_ref: rootMessageRef, key: "+1" },
      }),
      { context: "bob add reaction" },
    );
    await submitSignedEventApi(
      request,
      fixture.bobToken,
      signedEventEnvelope({
        actorId: fixture.bob.id,
        realmId: fixture.realmId,
        kind: "ak.reaction.remove",
        payload: { target_ref: rootMessageRef, key: "+1" },
      }),
      { context: "bob remove reaction" },
    );

    const events = await accountSubscribeTimelineEvents(
      request,
      fixture.aliceToken,
      fixture.realmId,
    );
    const rootProjection = events.find(
      (event) => event.event_id === rootEventId,
    );
    expect(rootProjection).toMatchObject({
      payload: {
        content: {
          mentions: [
            {
              kind: "mention",
              subject_account_id: accountActorId(fixture.bob.id).account_id,
            },
          ],
        },
      },
    });
    expect(rootProjection?.payload).not.toHaveProperty("mention_routing_hint");

    const reactionEvents = events.filter(
      (event) =>
        (event.kind === "ak.reaction.add" ||
          event.kind === "ak.reaction.remove") &&
        (event.payload as { target_ref?: string })?.target_ref === rootMessageRef,
    );
    // Keep authorization evidence out of failure output while comparing the
    // same public reaction fields as the protocol assertion below.
    expect(reactionEvents.map((event) => ({
      actor_id: event.actor_id,
      kind: event.kind,
      payload: { key: (event.payload as { key?: string }).key },
    }))).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          actor_id: accountActorId(fixture.alice.id),
          kind: "ak.reaction.add",
          payload: expect.objectContaining({ key: "+1" }),
        }),
        expect.objectContaining({
          actor_id: accountActorId(fixture.bob.id),
          kind: "ak.reaction.add",
          payload: expect.objectContaining({ key: "+1" }),
        }),
        expect.objectContaining({
          actor_id: accountActorId(fixture.bob.id),
          kind: "ak.reaction.remove",
          payload: expect.objectContaining({ key: "+1" }),
        }),
      ]),
    );

    const replyProjection = events.find(
      (event) => event.event_id === reply.event_id,
    );
    expect(replyProjection).toMatchObject({
      payload: {
        reply_to_id: rootMessageRef,
      },
    });
  });
});

async function createChatApiFixture(request: APIRequestContext, label: string) {
  const stamp = Date.now();
  return await createTwoUserMessagingRealm(request, {
    label,
    title: `${label} ${stamp}`,
    realm: {
      historyAccess: "all_history_for_current_members",
    },
  });
}
