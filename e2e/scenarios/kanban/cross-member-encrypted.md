# 跨成员加密看板(另一成员解开他人加密卡片内容)

## 目标

新增具名日程分支（Inkson #41）：成员已加入且正文实际解密后，创建者通过正式卡片日程编辑器提交新的时间、时区和加密地点。原真实提交不得含地点明文；另一成员须读取真实地点，完整冷刷新后仍可读，同时正文和既有反向写入、存储加密及禁止prejoin原行探测断言保持。此分支与基本晚加入场景、三方权限拒绝恢复、实际附件选择/上传/接收一起由 PR CI 的 `joint-collaboration` project 精确选择四条业务测试；运行中的门不记通过。

验证 **另一个成员**(非创建者、非同账号第二设备)加入已接受 MLS Genesis 的 Realm 后,能真正**解密**看板卡片的私有内容(`encrypted_content`/description),并在明确授权后双向编辑、刷新恢复。

对照现状(都不覆盖本场景):

- `kanban/end-to-end.spec.ts` —— 只测**创建者设备本机**加密内容往返。
- `encryption/mls-group.spec.ts` "joined member decrypts E2EE timeline" —— 另一成员解密,但只测**聊天消息**,不测看板卡片。
- `encryption/mls-group.spec.ts` "fresh device ... refuses" —— **同账号第二设备**,且断言的是**拒绝写入**,不是成功解密。

不验证:密钥备份/恢复(encryption/key-backup)、加密附件、加入前历史共享(单列)、跨服务器 MLS 联邦。

## Spec 锚点

- `crypto-media/encryption-and-audit.md` §2.2-§2.4 —— Welcome/Commit、application envelope、sync+epoch
- `governance/history-visibility.md` §3.1 —— 晚加入成员不需要 position 0 原始行；从同 cut 的已验证 current 与 Welcome 恢复，不能为创建者分类越过历史 floor。
- `models/realm-and-space.md` §2.2 —— accepted Genesis 与 `since_join`
- `models/realm-and-space.md` §3.7.2 —— E2EE Realm
- `models/strand-and-message.md` §2-§3 —— Strand 私有 `body` 内容路径
- `sync/invite-addressing.md` §2 / §5 / §7 —— holder 主动交付的 locator 与默认私有投递策略

## 拓扑

- 1 × coland + 1 × coauth(设备授权 KeyPackage 需要真 DPoP session-grant)

## Actors

| 名字 | 角色 |
|---|---|
| alice | Realm owner + MLS group creator,写加密卡片 |
| bob | 第二个 member,加入后**解密** alice 的卡片私有内容 |

## Pre-conditions

- 两人各持真 coauth DPoP session-grant(device-authorized KeyPackage 的前提)
- **本场景是 crown-jewel 跨成员路径**:coauth 起来时(`COTEST_REQUIRE_JOINT_STACK=1`)缺 session 必须 **fail-loud**,不得静默 `test.skip` 造假绿

## Steps

**顺序关键:内容必须在 bob 加入后创建。** 否则加入前内容对 bob 既被 history_access=since_join 裁剪、又因 MLS 前向保密(bob 无该 epoch 密钥)解不开——皆为正确行为,不是本场景要验的协作路径。

加入后首次解密与重新加载期间，观察 Bob 的真实 `/_arkret/self/streams/scan` 请求，断言没有对本 Realm 的 `before_position=1, limit=1` 创世原行探测。此断言与已有私有卡片正文解密、冷刷新后持续可读及反向协作一起成立，不拦截或伪造任何响应（Inkson #37 回归）。

1. alice 建**空** Realm，随后接受 MLS Genesis；history policy 为 `since_join`。
2. bob 先授权 invite consent 并通过标准接口签发 locator；alice 使用该 locator 在界面中邀请 bob。此时 Bob 尚未开启浏览器／发布 KeyPackage，邀请事实必须持久化，状态不得伪称 `MLS Welcome queued`。裸地址在缺省策略下进入 quarantine，不能用放宽默认策略替代引介证据。
3. bob 开启浏览器完成恢复策略与首个加密备份（其 PCR 已有 consent 前驱），发布真实 KeyPackage 后 accept **加入**并收到有效 Welcome。此后内容才是 bob 可合法见+可解密的加入后内容。
4. alice **加入后**建 board + list + card（title 使用加密 metadata），等待卡片脱离草稿态、取得已确认的 Strand 身份后，再给 card 加**加密 description**(私有 `body`);断言 `ak.strand.update` 被接受且 description **不以明文出现在 wire**。
5. **跨成员投递闸门**:以 bob 身份使用 `POST /_arkret/self/streams/scan` 查询 Realm stream，结果必含 board space id(隔离 coland 投递 vs inkson 投影)。
6. bob 深链进 `/kanban/{realm}/board/{boardId}`;bootstrap **backfill realm 事件并 ingest 进 raw_operations**→board Space 投影进 switcher→路由/auto-select 选中→列表卡片渲染。
7. **核心断言**:bob 打开卡片,`card-description-panel` 含 alice 的明文 description,且 `card-detail-body-locked` 计数为 0(真解密,非锁态)。
8. **假绿护栏**:目标卡不得渲染成 `kanban-card-redacted`(解密/水化失败占位)。
9. **reload 存活**:bob 刷新后卡片与解密正文仍在(防"闪现即消失"= live refresh 覆盖 bootstrap backfill)。
10. alice 通过正式 `ak.capability.grant` 独立授予 bob 卡片创建/放置，以及带 `allowed_write_fields=[content,encrypted_content]` 的 Description 编辑权；membership 不替代写入授权。Bob 修改 Alice 卡片，Alice 解密修改并刷新恢复。
11. **反向解密**:bob 建自己的卡，等待已确认 Strand 身份后写入私密 description；alice 必须看到卡片、实际解密正文并编辑该卡；Bob 刷新后解出 Alice 的修改，本地存储不能泄露正文。
12. **原始 wire**:alice 使用 `POST /_arkret/self/streams/scan` 拉取原始事件，双方 description 及修改正文均不得以明文出现。

## 关键前置(harness/产品修复,均为让本场景真正跑通)

- coauth registration 以 root-anchored PCR genesis 接受的 `did:webvh:…:webvh:` principal DID 作为 grant subject；harness 采用它当 `user.did`。
- session setup 复用 genesis 中已接受的 founding device，使其可发布 MLS KeyPackage。
- invitee 读加密内容前弹"Set up 24-word Recovery Key"必答模态,测试自动完成。
- inkson kanban bootstrap:backfill 在 board-View 门之前跑,并把事件 ingest 进 `raw_operations`(跨成员 board/card 投影的真修)。

## 关键 testid

- 板选择/深链:`/kanban/{realm}/board/{boardId}`(boardId 从建板后 URL `/board/ak:space:` 抽取)
- 卡片:`kanban-card`(真卡)vs `kanban-card-redacted`(失败占位)
- 解密证据:`card-description-panel`(明文正文) + `card-detail-body-locked`(锁态,须 count=0)

## 已知会红即为抓到真 bug 的类别

`invitee 见 0 卡`、`对方 board 闪现即消失`、`card 卡 Restoring`、`body locked 解不开`、`MLS Security Frontier 漂移`、`加入前历史`。本 spec 任一断言变红,基本就命中其中之一——这正是它存在的意义。

## Outbound crash matrix

创建向导选择 MLS 和默认讨论串时，首次网络提交前核对加密 IndexedDB 中的 `genesis_staged` 记录、完整原签请求与幂等键。默认讨论串创建、设为默认及携带组状态的 Genesis 与 Realm 前缀在同一个请求中提交，所有槽位按顺序返回对应 Commit。若真实 Station 接受后丢失响应，客户端重放同一请求及幂等键。两种场景都要求 ready 回执与原 Genesis 一致，创建加密看板和卡片，刷新后仍能解密，并验证本地持久化不含明文。

同一主链另覆盖三个发送方刷新断点；均操作完整原子 `MlsCommitSubmission`，不替换签名 Event 或服务器结果：

- `commit-response-lost`：服务器实际接收 Commit 后丢弃 HTTP 响应，刷新 Alice，再恢复传输。
- `welcome-before-durable`：完整 Commit＋Welcome 请求尚未发往服务器时断开提交，刷新 Alice，再恢复传输。
- `welcome-response-lost`：服务器实际接收完整 Commit＋Welcome 事务后丢弃响应，在发送方安装 staged state 前刷新；它与 Commit 响应丢失是同一原子事务边界。

每项都必须完成双方私密正文解密、Bob 刷新重读、本地存储与 wire 无明文检查；观察到的目标
EventId 必须保持唯一且等于断点前原 ID，完整提交字节必须逐字一致。仅重试请求或只见到 epoch/Welcome 不算通过。
此矩阵不替代多个接收端中仅部分 Welcome 已 durable 的独立验收。

## 私有安装 readiness

`private-state-blocked` 延迟 Bob 的只读 KeyPackage claim 查询，保留正式 Account current、Commit、Welcome 和所有签名输入。
已有唯一 accepted List 的结构仍可见时，按结构定位列表。按 content-history §4 检查 Board 标题的精确历史授权及解密结果。若 List 或 Card 标题已展示，必须有该对象独立的授权证据，List 允许匹配当前标题批次。
公共详情同步完成后，Add Card 和带非空草稿的发送按钮都必须禁用。恢复查询后必须完成私有安装、解除发送限制、解密、双向编辑与 reload。
该断点用于区分公共详情 baseline 与密码学可写状态，不用伪造成功响应或修改 current 值。

## 非终局 authority outcome 与重启

`retryable-unavailable` 在原子 MLS Commit／Welcome 请求到达治理站前返回正式 `retryable_unavailable` outcome，不伪造 Commit。sender 刷新后仍由原耐久队列自动发送相同 EventId 与签名 bytes；恢复真实 transport 后完成 Welcome、双向加密卡片与 reload。该分支必须保留可诊断 authority status／reason，队列不得落为终局 rejected 或依赖交互再次 requeue。

## 连续 accepted Commit 恢复

`late-transition-tail` 在 Bob 已耐久持有 epoch 1、解密并刷新旧卡片后，再邀请真实第三成员 Carol，等待 accepted epoch 2。
Carol 按自身 Welcome 加入；Bob 不取得 Carol 的加入 secret，必须在刷新后由获准连续 Commit tail 恢复原私有组，继续双向编辑与创建加密卡片。
等待 Commit 的助手检查 `next_epoch`，不能把此前 epoch 1 的 Commit 当成第三成员已加入的证据。

## 退役的历史共享分支

现行 v1 `models/realm-and-space.md` §2.2 要求 MLS Genesis 接纳时 current history policy 为 `since_join`；
`all_history_for_current_members`＋MLS 与 exporter history-key 分支已删除，不能作为合法产品验收。
对应旧浏览器用例已移除；激活选择的拒绝门由 `views::setup::helpers::tests` 验证，不增加跳过测试。

`quarantines record/private/queue/index/write_failure inconsistency` 先通过真实产品创建、加密卡片、解密和 reload，确认完整 `ready` record 与同 vault index，然后使用实际 non-extractable wrapping key 在严格 ciphertext compare 的 IndexedDB readwrite 事务中损坏本地恢复记录。分别覆盖不可解码的 private carrier、可解码但不能恢复的原 RFC private bytes、原 frozen queue 请求不一致、ready index 缺失；第五例在真实 SubtleCrypto 加密隔离提交时拒绝写入。失败写入必须保持整个原持久 record/index，不能显示已提交的隔离；重新打开后产品必须提交 `quarantined`、保留最后状态／失败 invariant／EventId／digest／queue id／已知 acceptance／检测时间／完整原记录和相关原队列，并移除 ready index。实际 Add Card 关闭、产品显示只读隔离提示、没有重试按钮，再次 reload 后诊断原样保留且不重新提交 create 或 Genesis。注入只操作认证过的本地 vault，不制造 wire authority evidence；全部仍为 fixture-only，不扩大为 UI 注册登录或跨设备证明。

`quarantines a rejected original independently proved accepted` 先注入本地 403 拒绝并保留9，再用独立 fixture HTTP caller 将完全相同的原 frozen request送达真实 Station并取得 accepted outcome。产品明确重试必须独立认证 accepted 原 Event，由9进入11，保留原拒绝、私有单元、signed coordinates及已知 accepted winner，不能把同一拒绝原件当新代或 distinct winner进入10。真实 snapshot cut不可用时只核原9原样并有界明确重试；reload后11诊断不变、无重试入口、不重新提交 create／Genesis。注入拒绝和独立 caller仍为 fixture-only；实际 Station acceptance不能将整个身份设置改标 live product。

Quarantine private／write-failure 切点保持原私有信封的合法 JSON 与字段坐标，只篡改合法 hex 密文，同时重算测试 fixture 声明的 private byte binding。因此 SDK opaque-byte 结构检查仍可通过，失败必须由持有原设备密钥的真实私有解密恢复入口发现；该切点不把 fixture vault 读写当作 portable authority proof。

## Durable Card placement recovery (1121)

The `card-before-send` and `card-create-response-lost` scenarios interrupt one
signed creation carrying the initial board, list and rank. Before transmission
the encrypted outbound vault retains the frozen draft. After response loss the
accepted Commit can also arrive by subscription. A fresh Chromium process
reopens the profile and any retry uses the same original bytes. Both members
verify the card in its intended list, decrypt, reload and edit it.

## Station restart and membership terminal UI (1121)

`recovers station-restart` finishes the real two-member encrypted exchange first,
then uses the original runner's process controller to terminate the owned Station
tree and restart its exact config, home and database. It requires a different PID,
the old PID in the controller's terminated identities, and a successful formal
`/_arkret/describe` probe. Both members reload and must decrypt both original cards
and their distinct private descriptions. A browser reload alone cannot satisfy it.

`recovers member-leave` submits the target's own `ak.member.state{membership=leave}`;
`recovers member-revoke` submits the creator/admin's `membership=ban` for that same
complete target Account ActorId. Both follow common-fields section 4.5 and the
closed membership payload. The target has a private description open at the real
accepted terminal change. Its plaintext, Card and enabled Card-create control must
withdraw before reload and remain unavailable after reload. The remaining member
must still decrypt the original content. These cases supply no mock 403, database
membership edits, synthetic current, or separate admin endpoint.
After reload the test waits for the authenticated product shell and observes DOM
mutations for five seconds; private Card content or an enabled Card writer must
never reappear. An empty not-yet-initialized document cannot satisfy this gate.

## History after the first 500 commits (1121)

`recovers history-after-501` inserts 501 distinct, SDK-signed metadata-free
discussion Strand creates into the real Realm stream after Bob joins, then
creates the encrypted Board, List and Card through Inkson. Bob's original browser
first reaches its actual encrypted send gate, then closes before the seed. Its
original persistent device profile restarts after the Card description commits,
retaining that endpoint's own durable MLS provider state. No product current,
history or private state is copied into the reader, and it cannot consume any
of the 501 live deltas or Card while stopped. Device lifecycle §10.2 does not
permit account recovery to recreate discarded endpoint epoch secrets or give a
newly admitted device earlier group state. Both readers' formal
500-row first scans must be truncated and exclude that Card Event; a scan after
the last first-page stream position must contain it. These fixture reads are
delivery oracles, not product requests or proof of the product's history coverage.
Bob must still decrypt the distinct Card description, retain it after reload,
and create his own Card that Alice decrypts. The test never injects a product
current snapshot or cached history. The fixture writer supplies no private Card
plaintext; this remains fixture-only evidence.

The case also creates a real Board and List before Bob joins, retaining their
accepted public identities and create position. Bob's historical scan must not
disclose that pre-join create, while his restarted browser must still show the exact
retained List under its current Board. Current structural coverage is checked
separately from historical Event disclosure; the test does not require sharing
pre-join MLS keys or private content.

Before the explicit collaboration grant, Bob submits a real SDK-signed,
metadata-free Strand create of the same valid shape used by the history seed.
The authority must return the registered `403 capability_denied`, and the
governing stream head must remain unchanged. Opening a local draft is not used
as evidence of write authority. The later granted Card creation and reverse
decryption remain required positive checks.

## Browser request costs and subscription fallback (1121)

The observer is installed before initial navigation and records browser HTTP
requests, encoded body/header byte counts, known list row counts, per-Realm
list concurrency, first reader display time, WebSocket application bytes and
logical channel opens. Node fixture/oracle requests are excluded. Unavailable
sizes/row counts remain null; open streams are not reported as zero-cost.
WebSocket byte counts exclude transport framing and TLS.

`recovers requests-websocket` requires an actual account subscription channel,
then repeats an authentic already-received account delta byte-for-byte 20 times.
It requires no new inventory list or stream scan in that steady interval.
`recovers requests-http-fallback` connects to the real advertised WebSocket and
injects a client-side 1002 close after the first real server frame (the backing
browser connection closes normally); the product must use formal
HTTP subscriptions and still complete the same encrypted two-member flow.
Both cases commit 20 real alternating archive/restore changes to the original
Card, require the final Card to decrypt, and assert no parallel inventory read
sets or unnecessary list rereads. The duplication and binding-failure cuts are
test instrumentation, not additional real server notifications or successful
WebSocket authentication evidence for the HTTP fallback case.

The HTTP subscription observer tees an observation branch of the original
Response stream. It retains only decoded byte/frame counts and bounded public
Event/Commit references, without modifying the product Response or exporting
frames. Both transport cases require the actual subscription to deliver the
final accepted Event or Commit before checking the restored Card, preventing an
unchanged initial Card from masquerading as recovery after twenty changes.

The two transport cases also create a second actual Board and Card, then use
the product Board selector 21 times without a hard navigation. The final Board
must show its original private Card and no Card from the other Board, with zero
inventory rereads during switching. This verifies Board-target switching; the
native session/HTTP tests separately cover complete Account/Station/device-bound
grant, provider/epoch replacement, last-waiter cancellation and late responses.

Before lifecycle changes, Bob sends twenty actual encrypted ordinary discussion
messages through the product UI while Alice keeps the Board open. Alice's real
subscription must deliver the final accepted cut and issue zero new inventory
lists. These messages exercise receive-chain/current updates that do not change
the Board inventory. The count is separate from the twenty lifecycle changes.
