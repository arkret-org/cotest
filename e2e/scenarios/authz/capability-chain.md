# Capability 授权链（事件面：grant 收窄 / revoke 级联）

## 目标

验证 capability 在事件面上的完整生命周期：grant 与 revoke 都是提交到 `/_arkret/self/events` 的事件
（`ak.capability.grant` / `ak.capability.revoke`），由 reducer 投影；以 `kind="grant"` 的
`issuer_authority_refs[]` 签发的 child grant 必须收窄、不得扩权/扩时；revoke 必须显式且沿 authority
chain 传播。同步 REST 授权面（`POST/DELETE /_arkret/self/authz/grants*`、
`GET /_coland/self/audit/events`）已从 spec 移除，本 scenario 不得复活它（SPEC-CR-020：零新增
operation）。用 `GET /_arkret/self/authz/effective-grants`（`ak.self.authz.grants.read.effective.v1`）
核对授予与撤销后的有效授权，并用实际签名事件提交验证准入结果。

## Spec 锚点

- `authz/capabilities.md` §3 — Grant 对象与事件铸造;§3.1a 首发 grant 的 issuer 自身权限上界(`grant_exceeds_issuer_authority`)
- `authz/capabilities.md` §10 — Authority chain；§10.1 收窄不变量（actions ⊆ issuer authority、resources 收窄、`effective_expires_at` ≤ issuer authority，违反 → `failed_precondition` reason=`authority_expiry_widening`（窗口）或 `schema_violation`（actions/resources 越界））；§10.3 revoke 因果传播（首发 `ak.capability.grant` 上界祖先关闭返回 `grant_exceeds_issuer_authority`，依赖操作返回 `capability_denied`）
- `authz/capabilities.md` §12 — Revocation 必须显式事件,不是删除记录
- `authz/event-auth-state-resolution.md` §6 — authority chain revocation 传播
- OpenAPI 的 `ak.self.authz.grants.read.effective.v1`（EffectiveGrantSnapshot）

## 拓扑

- 1 × coland + 1 × coauth

## Actors

| 名字 | 角色 |
|---|---|
| alice | Realm owner,grant issuer |
| bob | grantee → child-grant issuer |
| carol | child-grant subject |

## Steps

### Phase A — §3 grant 生命周期

1. alice 建 Realm(API 面 `ak.realm.create`)
2. 用有效授权快照确认 Bob 尚无此次消息授权，并验证其签名消息提交被拒绝
3. alice 提交 `ak.capability.grant` 事件(issuer=alice、subject=bob、actions=[`ak.message.create`]、`expires_at=+1h`,grant 对象带 detached-JWS proof)
4. 断言 Bob 引用新授权的签名消息提交成功
5. 断言:`GET /_arkret/self/authz/effective-grants?subject_actor_id=<percent-encoded JCS ActorId>&realm_id=<R>`（bob 使用完整 `ActorId`，含 principal／Station；realm owner 可查）返回的 EffectiveGrantSnapshot 含该 grant id

### Phase B — §10 合法收窄再授权

6. alice → bob parent grant(`expires_at=+1h`)
7. bob 提交 child grant：`ak.capability.grant` 且 `issuer_authority_refs=[{kind:"grant",grant_id:<parent>}]`、同 action 集、`expires_at=+30min`（严格早于 issuer authority）
8. 验证 Carol 的有效授权快照包含子授权，并提交引用该授权的签名消息

### Phase C — 再授权不得扩权（§10.1 / §3.1a）

9. bob 只持有 `ak.message.create`；bob 试图以该 grant 为 issuer authority 给 carol 签发 `ak.moderation.decision`
10. 断言:事件提交被 reducer fail-closed 拒绝(4xx;code ∈ {`failed_precondition`,`schema_violation`,`grant_exceeds_issuer_authority`})
11. 验证 Carol 的有效授权仍无 `ak.moderation.decision` 动作

### Phase D — 再授权不得扩时（§10.1）

12. parent grant `expires_at=+30min`;bob 试图给 carol 子 grant `expires_at=+2h`
13. 断言：拒绝（code ∈ {`failed_precondition`,`authority_expiry_widening`,`grant_exceeds_issuer_authority`}）
14. 验证 Carol 的有效授权快照未增加被拒绝的子授权

### Phase E — §12 显式 revoke + §10.3 级联

15. alice 提交 `ak.capability.revoke { grant_id: <parent> }`
16. 验证 Bob 与 Carol 的有效授权快照分别移除父授权和子授权
17. bob 再以已 revoke 的 grant 为 issuer authority 发起新 grant
18. 断言:拒绝(code ∈ {`failed_precondition`,`grant_exceeds_issuer_authority`})——上游 revoke 的本地可见性优先于 child 的 causal 视图

## Edge cases(后续扩展,当前未覆盖)

- **expiry 自动失效**:grant 到期后无需显式 revoke 自动失效(需要时间推进 hook)
- **resource selector 收窄**：child resources 必须是 issuer authority 的 selector-narrowing 子集（`resource-selector-grammar.md`）
- **authority cycle / depth**：§10.2 cycle detection（`authority_cycle`）与 `max_authority_depth`（`authority_depth_exceeded`）
- **audit 事实面**:grant/revoke 作为事件本身即审计事实,经事件查询面(`/_arkret/self/events` query)或 `/_coland/` 产品审计面读取;旧 `GET /_coland/self/audit/events` 端点已移除

## Implementation notes

- 事件面 helper:`grantCapabilityEventApi` / `buildCapabilityGrantEnvelope`(负例 raw 提交)/ `revokeCapabilityApi`(`e2e/helpers/coland-api.ts`)
- coland 的 child grant 校验在 reducer（`apply_capability.rs`）：issuer 必须是 referenced grant 的 subject、realm 一致、actions/resources 不超过 issuer authority union、expiry 不得晚于对应 authority、ancestor 被 revoke → `grant_exceeds_issuer_authority`（依赖操作 → `capability_denied`）
- 高层写事件引用授权走信封 `refs[role="authorized_by"]` 直接指向不可变 grant（`ak:grant:` id），不得使用承载 Event id alias。

## 总耗时预估

约 30-45s(纯 API 面,无浏览器)。
