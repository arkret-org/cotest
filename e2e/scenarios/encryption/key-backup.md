# 密钥备份与新设备内容恢复

## 规范与边界

本场景对应 `e2e/tests/encryption/key-backup.spec.ts`。规范真相源是 `arkret/spec/v1/`：

- `identity/key-management.md` §3.3、§7：24 词 Recovery Key、备份用途隔离、恢复与自动持续备份。
- `crypto-media/device-lifecycle.md` §2、§9.2、§12：设备授权、KeyPackage、已有成员设备的私有 leaf allocation、备份接口。
- `crypto-media/content-history.md`：Content Epoch Root 与内容槽的恢复、原件验证、当前读取资格。
- `crypto-media/encryption-and-audit.md` §2：真实 MLS group、Add/Welcome 与发送门。

恢复材料解开旧内容不代表新设备已经取得当前 MLS leaf。备份不得克隆旧设备的活跃 MLS 私态、重置 epoch 或替代新设备自己的 Add/Welcome。账号身份恢复与旧 generation 的 fencing 由 `identity/` 场景单独验收。

## 拓扑与参与者

运行真实 Coland、独立 Coauth 与 Inkson WASM。A1/A2 使用同一完整 Account 的两个独立浏览器 profile：device-A 创建加密 Realm，device-B 先完成合法设备授权，再恢复内容。device-A 保持有效，承担指定 MLS committer。

Recovery Key 只在测试内存与正常秘密输入边界传递。关闭 trace、视频和自动截图，产物不得保存词串、私钥、解密后的密钥包或带认证头的请求。

## 验收路径

### 备份目录与首次配置

1. 已授权设备读取正式 `/_arkret/self/keys/backups`，要求 HTTP 200 与规范目录形状。
2. 列表仅披露允许的元数据，不披露明文密钥或 Recovery Key。
3. 首次配置通过产品 UI 保存 Recovery Key，并提交真实恢复 policy。
4. 检查 accepted active-series pointer 所指的 durable `secret_storage` 备份，以及 `recovery_public_key` recipient 与 `mls_account_secret` 项。
5. 直接替换已有恢复策略仍须按规范走 staged handoff。

### A1：历史消息恢复与独立新设备写入

1. device-A 配置恢复材料，创建真实 MLS Realm，写入三条加密消息。
2. 每次 accepted 写入的所有登记内容槽必须被已经观察到的 durable Content Epoch Root 备份覆盖。同 epoch 可以复用此前已耐久的根，不能要求每条消息都产生一份新备份。
3. device-B 通过真实登录与设备批准取得自己的授权，使用 24 词 Recovery Key 完成恢复。
4. 新浏览器从真实 Station 原件与备份中读出三条历史消息。
5. device-A 从产品 UI 导出自己当前 committer 与已验证 group 设置。device-B 对自己的首叶签署私有 `mls_leaf_allocation`，通过正常 JSON 交接由指定 device-A 导入。
6. 实际 claim、winning Add 与 device-B 自己的 Welcome 完成后，device-B 才能发送新的加密消息。
7. 保留真实 SessionGrant 轮换故障：同一文档内的旧读取被拒绝后，实际 Rust transport provider 使用 successor grant 恢复对应读取及订阅。
8. 检查旧 accepted 消息与 Genesis 的 Event、StreamCommit 均未被替换或重复，新设备只产生一次 accepted Add；重载后仍能读回内容。

### A2：恢复后的 Kanban 写入

1. device-A 创建加密 Realm、Board、List 与 Card，并验证已有加密内容的 durable 备份覆盖。
2. device-B 完成合法设备授权与内容恢复，真实打开同一 Board/Card。
3. device-B 为自身首叶签名并交给 device-A，经规范 Add/Welcome 进入当前 group。
4. 使用产品 Markdown 编辑器修改 Card description；等待实际 accepted `ak.strand.update`。
5. 验证写入仍加密、所有登记内容槽有 durable 根备份，并在 device-A 上读回相同详情。

### A3：真实密码/OIDC 登录

使用真实 Coauth 注册与密码/OIDC 登录流程，在空 profile 中完成适用的设备授权和恢复。检查实际 SessionGrant holder proof、正式备份读取与历史内容恢复，拒绝用开发登录或伪造会话结果替代该路径。

## 通过判据

- 成功来自真实服务的 accepted 原件、covering Commit 与可读回的业务内容。
- 新设备既有历史解密与新内容发送分别证明，不能以恢复根替代当前 endpoint 授权。
- 私有 leaf allocation 使用目标设备自己的真实签名，未放宽服务器的 membership、设备、KeyPackage 或 MLS 门。
- 不出现 MLS runtime、快照解密、payload schema 或正式读写接口的非预期协议错误。
- 历史恢复不复制旧 endpoint 的活跃 MLS 私态，不创建第二组，也不回退 epoch。

实际通过数、源码版本与原始产物位置记录在每轮 joint-full 报告中；本文件描述验收合同，不代替运行结果。
