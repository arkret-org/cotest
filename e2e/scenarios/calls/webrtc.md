# Inkson 双人 WebRTC 通话

[浏览器用例](../../tests/calls/webrtc.spec.ts) 使用 `@webrtc-ui` 选测。用例需要 Chrome、Inkson 测试构建、同站 Coland 和 Coauth，以及可完成注册的邮件通道。单站运行可在配置好的联验环境中执行以下命令。

```powershell
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-full -ServerCount 1 -PlaywrightProject chrome -StartCoauth -StartMockEmail -Grep '@webrtc-ui'
```

## 业务流程与判定

1. Alice 和 Bob 分别注册账号，用各自的 DPoP 会话登录独立浏览器上下文。Alice 创建启用 MLS 的 Realm。Bob 允许 Alice 发送群邀请和视频来电，接收邀请并加入。用例核验实际 MLS 成员提交。Alice 创建默认讨论区，显式授予自己非事件动作 `ak.call.signal.send`，授予 Bob 通话、信令和录制权限。双方均须读到同一个默认讨论区并完成聊天页同步。
2. Alice 在聊天页选择 Bob 发起视频通话。Station 接纳 `ak.call.create` 后，客户端发送绑定该通话的邀请。发送端得到 `deferred`，仍须等 Bob 的来电界面显示同一通话并实际接听。两端都须进入活动状态，并从各自的归属站取得本次通话的 P2P ICE 配置。
3. Chrome 使用虚拟摄像头和麦克风作为输入。浏览器按 Inkson 来源授予媒体权限，应用自行协商真实 WebRTC。联验脚本为托管站启动监听本机回环地址的 STUN 服务，运行结束后回收。每个窗口须播放另一端的音视频。测试通过 Chrome 调试协议只读采样现有连接，检查两个方向的音频收包数和视频解码帧数持续增加。
4. Alice 静音并解除静音。界面按钮、发送端实际麦克风轨道和 Bob 看到的静音标记都须随之切换。
5. Bob 首次打开录制确认后取消。再次明确确认前不得提交录制开始事件。确认后核验 Station 接纳的 `ak.call.recording.start` 包含当前通话、参与端点、显式同意及可见通知声明。双方均须看到录制提示。停止时核对同一录制片段的 `ak.call.state` 转换与双方的结束处理提示。
6. 双方各自离开通话，核对结束界面和远端媒体元素释放。

## 验收边界

本用例验证参与端点录制的授权、提示和停止。录制产物生成、加密上传、最终可读状态以及独立媒体服务 Cadra 的处理需要另外的实跑证据。群组 SFU、屏幕共享、拒接与未接来电、强制 TURN、续期、重新协商和主持管理等场景保留为独立验证项。运行结果以当次实际通过的断言为准。

规范依据为 `arkret/spec/v1/zh/crypto-media/webrtc-signaling.md` 第 3、3b、4、5、6 节和 `arkret/spec/v1/zh/crypto-media/call-state.md` 第 4、5 节。API 路径以当前 `artifacts/registry/operation-registry.json` 为准。
