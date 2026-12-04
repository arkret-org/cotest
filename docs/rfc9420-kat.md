# RFC 9420 固定语料的真实执行

`ak.suite.mls.rfc9420_kat.v1` 使用正式注册的 `ProductionCorpus` 执行器。它调用 SDK 锁定 OpenMLS 的实际原生算法及 codec，保存独立 libtest 账本，再逐文件、逐 array index 核对所有 suite 1 匹配行。当前固定语料为 5 文件、114 行。它不产生虚构的 named case，不代替其余入口或正式 SDK 支持声明。

规范入口是 `arkret-spec/spec/v1/artifacts/fixtures/mls-rfc9420-kat-fixture.json`。所有文件必须在解析前匹配其中的 SHA-256；下载仅使用固定 commit，已有缓存损坏时直接失败。缺少匹配行、遗漏、重复、替换、未知字段、错误绑定和 ignored 原生测试均拒绝。

## Windows 准备

从工作区根执行，准备目录须为全新的 D 盘 owner artifacts 路径。当前 SDK 锁定的 wasm-bindgen 家族对应测试依赖 `0.3.79`；该参数只约束隔离测试构建，177 项 SDK 正常依赖仍须通过版本、来源、依赖边和 feature 核对。

```powershell
./cotest/scripts/rfc9420-kat/prepare-native.ps1 `
  -Workspace D:/Works/arkret-org `
  -PreparationRoot D:/Works/arkret-org/cotest/artifacts/rfc9420/preparation-1 `
  -WasmTestVersion 0.3.79
```

工具从 Cargo 的实际依赖图定位已锁定源码，导出隔离副本；仅附加测试适配器、保留 SDK feature 的无行为 bridge 和测试构建配置，不修改依赖缓存或生产工作树。构建前后逐文件核对，保存完整源码、lock、依赖图、工具链和实际二进制。准备与编译均为零执行授信。

## 注册入口执行

```powershell
. ./arkret-work/tools/use-d-drive-cache.ps1 `
  -Workspace D:/Works/arkret-org `
  -TargetDirectory D:/Works/arkret-org/cotest/artifacts/local-cache/curation-target
$env:COTEST_RFC9420_ADAPTER = 'D:/Works/arkret-org/cotest/artifacts/rfc9420/preparation-1/adapter'
$env:COTEST_ARTIFACT_DIR = 'D:/Works/arkret-org/cotest/artifacts/rfc9420/registered-1'
New-Item -ItemType Directory -Path $env:COTEST_ARTIFACT_DIR
Set-Location cotest
cargo metadata --format-version 1 --no-deps
python -B scripts/run-native-rust-tests.py `
  --libtest-report "$env:COTEST_ARTIFACT_DIR/libtest-report.json" `
  cargo test --locked -j 4 -p cotest --test rfc9420_corpus_live `
  -- --ignored --nocapture --test-threads=1
```

执行器每次使用新的证据目录并实际运行冻结二进制，不读取旧 pass 代替执行。输出保存于指定 owner artifacts；包含源码前后快照、实际命令、独立原生结果文件、逐行 marker 和 `verified-rfc9420.json`。完整审计保留单独的 `production_corpus_executions`，仍拒绝其它未接线、失败、未证明或缺 required-case 的义务。

## 编码与接纳边界

固定版本的[语料说明](https://raw.githubusercontent.com/mlswg/mls-implementations/cfd450286d1bfd9cd2519b95c80f9771f94a5b1a/test-vectors.md)将 Messages 定义为独立于协议语义的编码测试。上游 runner 遗漏的 ReInit、ExternalInit 和 GroupContextExtensions 字段，通过现有生产 TLS 字段类型完整解码并逐字回编。带有非法 GroupContext 扩展的编码样本仍被生产 `ProposalIn` 语义校验拒绝；该独立断言与原生结果一同保存。其它原生 crypto、key schedule、message、Welcome 和 TreeKEM 判定直接复用锁定实现。
