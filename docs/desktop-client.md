# Veil 桌面客户端方案（已搁置）

| 项 | 内容 |
|----|------|
| 状态 | 搁置，2026-09-07 |
| 取代方案 | [`multi-node-cli.md`](multi-node-cli.md) |

## 为什么搁置

原方案要解决的三个问题里，只有「托盘上单独开关某一条隧道」真的需要 GUI；「多节点同时连」和「不用手改 JSON 也能管节点」用 CLI 就能解决，而 GUI 是整个方案里最重、最容易出问题的部分：

- 状态机按 WireGuard 式长连接设计，但 `TunnelClient` 是按需建连的端口转发器，「PID 活 + 端口在听」说明不了 Token 对不对，验收「错 Token 显示失败」无法成立。
- 端口探测若用 TCP connect，每次轮询都会在服务端真的开一条会话。
- PID 文件按传入名字命名、`tokenFile` 在加载阶段读取，会让 GUI 与 CLI 看到不一致的状态或干脆列不出节点。
- WPF 托盘、FileSystemWatcher 去抖、Job Object、单实例、JSON 写回保注释等都是 GUI 才引出的成本。

## 现在怎么做

`veil up` 在一个进程里把所有 `enabled` 节点连上，启动时对每个节点做一次握手探测，`veil status` 看状态，`veil service install up` 开机自启。详见 `multi-node-cli.md` 与 README「客户端」节。

## 若将来要做 GUI

在 `veil up -d` + `veil status --json` + `veil-up.status.json` 之上加一层薄壳即可：托盘读状态文件刷新，点开关就改 `enabled` 后 `down` / `up`。不要把隧道塞进 GUI 进程，也不要另起一份状态源。
