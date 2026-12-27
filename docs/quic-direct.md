# 形态 D 的 WSS 配对和可选 QUIC 数据通道

默认路径仍是 Client 和 Agent 各自出站连接 Veil.Relay，业务经 WSS 中继。现场只允许 TCP 443 时沿用原配置。QUIC 是每条新连接可选的优化，无法把已有 WSS 连接的公网端口当成 UDP 映射复用。

## 部署条件

- Client 与 Agent 已按[反向中继指南](reverse-relay.md)配置 WSS、账户、站点、目标白名单和相同的独立 E2eToken。保留原有 Relay 认证与授权。实际部署校验证书，不要启用 Insecure。
- Agent 有一个客户端已能到达的单播 IP，例如直连的 WireGuard 地址、可路由的 IPv6 或同一 LAN 的地址。Agent 每个会话临时绑定一个 UDP 端口。限制防火墙放行范围，优先在专用隧道接口上试用，避免对公网开放大段 UDP 入站。
- 两端 .NET 的 System.Net.Quic 支持可用。Linux CI 使用 libmsquic 2.5.9。缺少原生库、只有一端配置或客户端未配置单独的 E2E 令牌时，不会发起 QUIC 协商。启用 E2eToken 后须两端匹配，否则原有认证会拒绝连接。
- 如果两端在 NAT 后面且还没有直连地址，先按 [WireGuard 双站点指南](mesh.md)完成探测地址互通。Mesh 使用 WSS 交换中继看到的 WG 端点，WG 的 UDP 套接字发包打洞。这里的 QUIC 在已可达地址上建连，未实现独立的 QUIC NAT 打洞。若目的只是让两个子网走直连，使用 Mesh 即可，无需再套一层 QUIC。

### 最小配置变更

东站使用 Veil.Client 访问西站 Agent。假设西站的 mesh 地址为 10.221.0.2，且 Client 所在主机能路由到这个地址。在西站原有 VeilAgent 配置中添加以下字段，保留 SiteId、Token、AllowedTargets 等配置。

```json
{
  "QuicListenAddress": "10.221.0.2",
  "E2eToken": "<独立的随机端到端令牌>"
}
```

在东站客户端配置的对应节点中加入以下字段。quicAddress 只读取节点自身的值，不继承 defaults。地址只写 IP，不能写域名、端口、通配地址或 Relay 的 IP。

```json
{
  "quicAddress": "10.221.0.2",
  "e2eTokenFile": "/etc/veil/west.e2e"
}
```

令牌文件内容与 Agent 的 E2eToken 相同。配置仅用于新连接。客户端出现 QUIC direct (e2e) 时，业务帧使用 QUIC。出现 relay→站点名 时，业务帧使用中继。启动探测 ProbeAsync 只检查原始中继路径。要回到全 WSS，移除 quicAddress 后重启客户端，保留已有 E2E 令牌。

## 协商、回退与撤权

1. 原有 ClientConnect、Dial、AgentAttach 和 paired 不变。用户、站点、并发和目标检查仍在 Relay 执行。Client 在端到端加密的 Open 中声明可选字段 quic=1。旧版 Agent 忽略该字段。Agent 校验 Open 与 Dial.Target 一致且目标在本地白名单中。
2. Agent 在绑定地址创建单会话 QUIC 监听。它通过密封帧 0x41 发送地址、临时端口、临时证书 SHA256 指纹和一次性随机票据。Client 只拨本地配置的相同 IP。地址不一致直接选择 WSS。每次只接受一条连接和一个双向流。
3. Client 校验临时证书指纹，随后才在 QUIC 上提交票据。Agent 验证票据后回复确认。双方尝试直连的预算各为 1500 ms。Client 在同一个端到端 WSS 会话发送密封选择帧 0x42。Agent 等待选择最多 5 秒。未建立直连时可以选择原 WSS。证书、票据、权限或协议校验失败则结束此次尝试。
4. Agent 确认选择后只拨一次目标 TCP，并在 WSS 上回复最后的 Status。数据流继续使用原有 WebSocket 二进制帧及端到端加密，直连时帧承载于 QUIC 双向流，应用字节不经 Relay。数据通道中途断开时结束当前 TCP，避免重放。应用重连可重新协商。
5. 直连时双方仍在已配对的 WSS 数据连接上每 10 秒交换一个存活字节，35 秒无响应或连接关闭就停掉数据泵。Relay 仍然管理活动会话。撤销用户权限导致原会话关闭，直连也随之结束。站点上的 Agent 注册连接与每条会话的 WSS 数据连接相互独立。

## 验证

[集成测试](../tests/Veil.Tests/QuicFallbackTests.cs) 使用环回 Kestrel 和临时证书，比较传输 256 KiB 并回显前后的 Relay 计数，验证撤权与单端未配置的情况。可设置 VEIL_REQUIRE_QUIC=1 强制检查原生依赖，防止缺少 QUIC 时只验证了 WSS。

[Linux 实验](../scripts/mesh-lab.sh) 从两层独立 NAT 后的站点启动发布后的程序，用 WG 探测地址传输文件，随后在 Agent 的 mesh 接口上丢弃 UDP，再用新连接经 WSS 传输相同文件并逐字节核对。CI 实验无法保证特定运营商线路的打洞成功率或实际带宽。
