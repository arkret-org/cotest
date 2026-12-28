# Joint E2E Scenarios

按 spec 的功能域组织的 e2e scenario 套件。文件名直接描述内容,**没有顺序号前缀**。

```
e2e/
  scenarios/      # 设计契约(actor / step / 断言 / spec ref)
    authz/        calls/        conformance/  discovery/
    encryption/   extensions/   federation/
    governance/   harness/      identity/     invites/
    joint/        kanban/       messaging/    models/
    spaces/       sync/         workflows/
  tests/          # 同结构,playwright 实现
    authz/        calls/        conformance/  discovery/
    ...
  mocks/
    mock-email.mjs mock-applet-registry.mjs mock-savfox-model.mjs
    _shared/keypairs.mjs _shared/inspect.mjs
```

每个 scenario 名(如 `kanban/end-to-end`)同时是 doc 路径、test 路径、与跨引用 token。完整对照见 [catalog.md](catalog.md)。

## 总览

场景数、用例数和跳过条件由 [catalog.md](catalog.md) 按源码统计。实际通过情况见该次运行的报告。

## 设计原则

1. **Spec-contract first** — 每条 fixme 都标了 scenario 引用 + 当前 owner gap。删除 `.fixme` 前必须走 [`docs/fixme-promotion-checklist.md`](../../docs/fixme-promotion-checklist.md)。
2. **UI 层 + 业务流程** — 每个 scenario 模拟真实多用户业务,不是单页 smoke。例外是 `harness/mocks-selftest`(纯 harness 自检)与 `spaces/admin-section-route`(inkson routing probe),两条都显式标注为 harness/probe-only。
3. **Spec-mirrored 目录** — 按 arkret 的域划分(`identity/`、`encryption/`、`sync/` 等),scenario 路径直接对应 spec 路径,导航零成本。
4. **Mock services** — 受管 Coauth 自动启用邮件服务，Savfox 模型由 `-StartSavfox` 单独管理。

## Mock services

| 服务 | 文件 | 触发 | helper API |
|---|---|---|---|
| Email | [mocks/mock-email.mjs](../mocks/mock-email.mjs) | `-StartMockEmail` | `mockEmailBaseUrl()` |
| Applet registry | [mocks/mock-applet-registry.mjs](../mocks/mock-applet-registry.mjs) | `-StartMockAppletRegistry` | `mockAppletRegistryBaseUrl()` |

`-StartMocks` 同时启用邮件与 Applet 注册服务。[自检](harness/mocks-selftest.md)覆盖邮件投递与 Applet 包签名。

## 编排约定

- 一个 scenario 一个 `*.spec.ts`,路径 `tests/<domain>/<name>.spec.ts`,doc 对应 `scenarios/<domain>/<name>.md`
- 唯二例外是 `tests/harness/mocks-selftest.spec.ts` 与 `tests/spaces/admin-section-route.spec.ts`,两条都有同名 scenario doc 并显式标注为 harness/probe-only
- `test.describe.configure({ mode: "serial" })` — actor 之间有时序依赖
- `uniqueUser("<domain>-<short>")` 避免跨 scenario 状态污染
- 关键 phase 末尾 `stepShot()` 留证据
- 暂跑不通的 spec 契约用 `test.fixme()`,正文留 `@blocking-on`、`@user-promise`、`@expected-live-by`
- mock 依赖型 live test 用 `test.skip(!mockXxxBaseUrl(), "...")` 在 setup 阶段优雅跳过
- 跨 scenario 引用按路径,如 `(见 identity/multi-device)`,不用 S# 顺序号

## 运行

```pwsh
# 单服务器；自动启动注册验证所需的 email mock，不启动其他可选 mocks
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -RunProfile joint-full

# 单服务器 + 全部 mocks
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -StartMocks -RunProfile joint-full

# 双服务器 + 全部 mocks(最大覆盖)
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -ServerCount 2 -StartMocks -RunProfile joint-full

# cotest 本地 multi-server profile(只跑 federation matrix)
& "D:\Works\arkret\cotest\scripts\run-server-conformance.ps1" -Profile multi-server

# 单个领域
& "..." -StartCoauth -Grep "encryption/"

# 单个 scenario
& "..." -StartCoauth -Grep "messaging/triad-collaboration"

# 验证两项共享服务
& "..." -StartCoauth -StartMocks -Grep "harness/mocks-selftest"
```

## 产物

`artifacts/runs/joint-e2e/<ts>-<profile>/`:
- `summary.md` / `scenarios.md` — 整体 + scenario 维度
- `junit.xml` — CI 友好结构化结果
- `playwright-report/` — HTML(含 trace/video/failure screenshot)
- `services/` — coland / coauth / inkson / mock-* 进程日志
- `screenshots/` / `diagnostics/`(console + network HAR)
