# 账号数据导出、擦除、审计与留存

## 验收范围

分别验证用户能取回获授权的个人数据、账号擦除不可逆、各存储边界的处置可核验，以及过期内容停止披露。每项独立记录结果。原生接口测试通过不能代替浏览器操作、后台清理证据或完整产品验收。

以 Arkret 当前 `spec/v1/zh/identity/account-lifecycle.md` §3、§7.1、§8、§8.1 为准。资料可见性见 `discovery/profiles-presence.md`，留存范围见 `governance/scope-settings.md` §4.3，操作和路径核对 `spec/v1/artifacts/registry/contract-registry.json`。

## 前置与现状

- 准备两座独立 Station，各自部署 Coauth 和 Coland。Alice 在原归属站登录，Bob 与她仅共享一个 Collaboration Realm。让外站实际持有 Alice 的受控副本，另测已离站的历史接收方。记录账号、完整 ActorId、服务身份、消息与附件引用、当前可见性及原始提交证明。启用推送的用例还需真实 Floria。
- Coauth 已有 Gate 处理器。Cotest 的 [原生测试](../../../tests/native_operation_contracts.rs) 中，`account_erasure_retains_native_terminal_intent_and_physical_receipt` 验证无撤回窗下的受理、跨站执行、恢复和分页核验，`departed_peer_recovers_only_the_sealed_account_status_chain` 覆盖历史接收方。执行前按 [原生运行器](../../../scripts/run-native-operation-contracts.py) 配置服务、数据库与证据目录，保存本次运行产物。
- Inkson 的 `src/transport/account_security.rs` 已有申请、持久化和恢复逻辑。完整导出流程、擦除确认与状态展示的浏览器验收仍待接入。本场景在 [目录](../catalog.md) 中尚无对应 Playwright 用例。缺少产品入口、测试数据或观察权限时，将对应阶段记录为阻塞。

## A. 数据导出（产品验收，待接入）

1. 擦除前建立 Alice 和 Bob 的消息、设备及可见审计记录。保存按主体和授权范围划分的预期清单，包含加密内容和另一账号的私有数据作为负例。
2. 当前 v1 未登记通用账号导出操作。待产品明确授权、交付方式、数据清单和审计约定后，从 Alice 的真实入口发起导出并读取交付物。对照清单逐项核验账号资料、空间、消息、设备和获准导出的审计记录，验证其他账号不能领取。
3. 对 Alice 有权且有密钥解密的本人消息，在受信终端核对原文。检查站点交付物不泄漏其他用户私有内容、会话凭据或 MLS 密钥。记录无法解密或缺失的项目，不能据部分结果判定完整导出通过。此阶段阻塞时另用独立夹具执行擦除。

## B. 申请、撤销访问与恢复

1. Alice 明确确认后，在普通会话之外安全保存账号、请求号和原持有者密钥引用。用有效 SessionGrant 与 DPoP 调用 `ak.gate.account.erasure_request.command.create.v1`（`POST /_arkret/gate/account/erasure-requests`），请求体仅含 `request_id`。先验证近期高风险认证缺失或超窗时返回 `reauthentication_required` 且零写入，再完成认证并申请。
2. 首次受理应返回 `202`、`application` 和 `read_grant`，核对账号和请求号。仍具披露资格且尚未签发终态时，同持有者同意图重试取得原申请，异号并发申请被拒绝。配置撤回窗时核对 `withdrawal_window_ends_at` 和到期前不签发，另测部署提供的撤回流程。无窗口时省略该字段，受理与签发同事务完成。
3. 以 Account Authority 签发 `erasure_pending` 的 AccountStatusRecord 为不可逆点。验证旧会话不能再写入，设备、Applet、KeyPackage、推送路由和待投递队列的撤销均有处置记录。注入失败并重启，核对继续执行且不重复已完成的副作用。禁止撤回或恢复账号，物理处置完成后账号仍处于该终态。
4. 模拟创建响应丢失、客户端重启和读票过期。用原持有者签名调用 `ak.gate.account.erasure_request.command.recover.v1`（`POST /_arkret/gate/account/erasure-requests/recover`），无需旧会话。核对原申请与新只读票，保留期限不延长。无效签名拒绝，未命中或超过保留期限返回 `404` 时停止自动轮询，保留请求号并显示结果未确认，禁止自动重建。

## C. 跨站处置与完成证明

1. 核对 `ak.peer.account_status.command.submit.v1` 传播和 `ak.peer.account_status.read.resolve.v1` 补取的原签连续链。接收方持久化围栏，按接收方、账号、触发记录和存储边界恢复执行。重放并发同步、迟到消息与索引更新，确认被覆盖的个人资料、附件和搜索结果不会重新出现。核查受控私有状态与密钥材料的实际处置，保留必要提交链和审计证明。
2. Bob 重新同步并以完整 ActorId 调用 `ak.self.actor_profile.read.resolve.v1`。失去唯一共享成员关系后应得到统一的 `profile_unavailable`。检查受擦除范围覆盖的历史投影、预览和目录索引不再披露内容，不要求重写 DID 或破坏原始提交。
3. 通过 `ak.peer.erasure_receipt.command.submit.v1` 和 `ak.peer.erasure_receipt.resource.get.v1` 核对回执原件。Alice 使用只读票与同钥 DPoP 调用 `ak.gate.account.erasure_request.resource.get.v1`（`GET /_arkret/gate/account/erasure-requests/{request_id}`）。首页省略游标，按 `next_cursor` 连续读取至 `has_more = false`，拒绝跨切面拼页。
4. 按 §8.1 重算站点与回执总数和摘要，核验已签清单、各站原签、主体、触发记录和边界覆盖。签发方与原归属站清单必须非空。仅符合条件、无强制边界且九类均空无保留的外站可提交 `no_applicable_boundaries`。缺页、漏站、重复或篡改均不得通过。
5. 仅在 `erasure_state = completed` 且完整核验通过、所有实际边界的胜出回执均为 `completed` 时认定协议完成。`partially_completed` 和 `blocked_by_legal_hold` 单独记录，后者是合法阻塞终态。核查受保护数据未误删。签名证明站点声明，实际清理另查各站授权证据。

## D. 留存与审计

- 另用未擦除账号和有合法留存配置的部署，准备到期、未到期、被引用及受保留保护的消息。若部署支持 30 天期限，用受控时钟跨过到期点并等待真实清理任务。验证到期前后普通读取、搜索、附件预览和派生索引，检查未到期内容仍可用、提交链可验证、受保护原件未误删。分别记录停止披露和物理清理结果。
- v1 的 `retention_policy_id` 不提供通用 TTL 设置。Coland 已有 `[expired]` 投影处理，须另证实际部署有可触发的到期任务。缺少配置或任务时自动到期验收仍阻塞，不能用预置占位符代替。
- 由独立授权审计员核对导出、受理、撤销、跨站处置、保留阻塞和清理的时间、主体、关联标识与结果。验证普通用户无权读取他人审计记录，证据中不保存明文、密钥或读票。仅执行分支可发布 `ak.audit.erasure_receipt`，零义务证明不得冒充删除记录。缺少审计来源的步骤保留为未验证。
