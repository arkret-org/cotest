# Realm Genesis Commit Stream

## Intent

Prove that Realm genesis is ordered by the governance Station's commit stream
and by nothing the producer authors. Replaces the retired
`events/batch-realm-bootstrap` scenario, whose entire subject — the
`(realm_id, actor_id)` authoring frontier and the client-side batch that
extended it — the authority-commit protocol deleted.

## Strand

2026-10-14：API-only 验收已迁至 `src/scenarios/realm_genesis_commit_stream.rs` 和
`tests/realm_genesis_commit_stream.rs`。自带真实 Station／PG 的具名用例验证创建、精确重放及后继写入；
`canonical_realm_genesis_api_migration` 通过 joint runner 在真实 Coauth／Coland 组合上运行。
`config/api-test-selection.json.native_live_migrations` 保留 operation→Rust test 映射，joint／release-gate
的无筛选运行强制执行，零 case、ignore 或失败都不能替代通过。日志写入运行目录的 `native-api-migrations/`。

1. Found Alice through the canonical bootstrap and obtain the exact DPoP-bound Standard SessionGrant.
2. Create a Realm through one `ordinary_realm_bootstrap` self-submit unit with
   a UUIDv7 idempotency key. Its ordered slots are create, profile, policy
   bundle, join rule, history access, discovery, conditional plaintext-visible
   services, and creator membership. The optional alias retains registry order.
3. Require an indivisible accepted outcome containing one StreamCommit for each
   submitted Event; no standalone founding write or partial acceptance counts.
4. Scan the Realm's own stream and assert the commits occupy positions
   `0..n-1`, each naming its predecessor commit and the exact Event it admits,
   all inside `StreamRef::Realm` for this Realm. There is no
   Realm-global chain and no Realm-global position to compare against.
5. Assert every accepted producer Event carries none of the retired envelope
   members (`actor_seq`, `prev_refs`, `preconditions`, `hlc`, `seal_ref`,
   `cell_writes`, `basis`).
6. Assert the genesis payload is the closed `realm-genesis.schema.json` object:
   display and visibility facets are separate Events, and v1 has no founding
   `ak.capability.grant` slot at all.
7. Resubmit the byte-identical complete unit with the same idempotency key.
   Assert `duplicate` with the original ordered commits and no stream changes.
8. Resolve the absent default discussion Strand through the normal helper.
   Assert `ak.strand.create`, `ak.realm.default_strand.set` and
   `ak.message.create` continue the same Realm stream with no gap.

## Acceptance

- A producer Event carries no position, predecessor, precondition or coverage;
  the `StreamCommit` supplies all ordering.
- The registered founding unit is accepted atomically as a contiguous prefix
  of one Realm stream, with an individual Commit per Event.
- An exact unit retry is a `duplicate` that replays the original commits and consumes
  no second stream position.
- Ordinary writes continue the same stream; no second ordering authority
  (actor frontier, Seal, CBS basis) is consulted anywhere in the strand.
- The scenario is tagged `@fully-implemented` so `joint-smoke` covers it.
