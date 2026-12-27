# 形态 D 的 Relay 配对和可选 QUIC 数据通道

默认路径仍是 Client 和 Agent 各自出站连接 Veil.Relay，业务经配置的通道中继。可使用 [WS、WSS 或原生中继](relay-transports.md)。现场只允许 TCP 443 时沿用原配置。QUIC 是每条新连接可选的优化，无法把已有 TCP 连接的公网端口当成 UDP 映射复用。

## 两种模式的共同条件

- Client 与 Agent 已按[反向中继指南](reverse-relay.md)配置中继、账户、站点、目标白名单和相同的独立 E2eToken。保留原有 Relay 认证与授权。实际部署校验证书，不要启用 Insecure。
- 两端 .NET 的 System.Net.Quic 支持可用。Linux CI 使用 libmsquic 2.5.9。缺少原生库、未配置单独的 E2E 令牌或只有一端启用时，默认策略继续走中继。启用 E2eToken 后须两端匹配，否则原有认证会拒绝连接。

## 独立 UDP 打洞（实验性，IPv4）

适合两个站点都在 NAT 后面，且允许对外 UDP 的形态 D 端口转发。Client 与 Agent 可使用原来的 Relay，不需要 WG、提前填写对端 IP 或在家庭路由器上开入站端口。需要双站点子网互通时，可用 [VeilNet](veilnet.md) 或 [WireGuard](mesh.md)。

### 配置

将下列字段分别合并到已有配置。把示例中的文档地址 192.0.2.10 换成可信、可达的 IPv4 STUN Binding 服务和端口（例如自行部署的 coturn）。这里仅接受数字 IPv4:端口。两端可各自指定服务。Veil.Relay 本身不提供 STUN，普通 WSS 反向代理也不会转发 UDP。无需向 STUN 提供 Veil 凭证。服务端能看到客户端的 UDP 来源，获授权的对端能看到公网映射。

Agent 的 VeilAgent 节点

```json
{
  "QuicStun": "192.0.2.10:3478",
  "E2eToken": "<独立的随机端到端令牌>"
}
```

Client 的 nodes 下对应站点（quicStun 不从 defaults 继承）

```json
{
  "quicStun": "192.0.2.10:3478",
  "e2eTokenFile": "/etc/veil/west.e2e"
}
```

客户端若同时填写 quicAddress，优先使用下面的固定 IP 模式。试用打洞时请移除 quicAddress。Agent 可以同时支持两种模式。回滚时删除客户端的 quicStun 和 quicAddress 并重启，保留原来的 E2E 令牌。

### 连接过程与限制

1. 配对和端到端握手完成后，Client 在新建的 UDP 套接字上发 STUN Binding 请求。每端最多两次，每次 500 ms。核对响应来源、事务 ID 和 XOR-MAPPED-ADDRESS。仅支持 IPv4，候选端口至少 1024。拒绝私网、链路本地和组播等地址。环回实验要求 Relay 与 STUN 均为环回地址，基准网段实验要求 STUN 也在基准网段。
2. Client 用加密的 Open 发送 quic=2 和 udpEndpoint。Agent 校验目标及本地白名单后进行 STUN 查询，在密封的 0x41 应答中返回映射、证书指纹和一次性票据。旧版 Agent 不认识此模式时直接返回原有 Status。单端开启仍可能产生本端 STUN 查询。
3. 两端只向当前会话的一个候选发包，每 120 ms 一次，最多 10 轮。Agent 收到正确的客户端凭证才发确认，Client 验证确认后才能启动 QUIC。UDP 端口探测不携带明文票据。仅在互信站点启用，对端可指定一个公网候选。STUN 映射本身不能证明对端身份。
4. .NET 10 的 QUIC 在回环上收发。每条会话用本机 UDP 转发保留原始外网套接字，连通后每 12 秒发一次保活。回环转发会增加 CPU 开销。客户端从收到应答起最多尝试 2.9 秒，Agent 从发出应答起最多尝试 3.6 秒，配对通道上等待最终选择最多 5 秒。证书与票据认证、选路提交及撤权与固定 IP 模式相同。
5. 日志出现 `QUIC punched (e2e)` 表示打洞后已完成直连。出现 `relay→站点名` 表示走中继。双端严格 NAT、按目的地改变映射、出口策略、UDP 被阻断或 STUN 不可用时，建连阶段默认可回退原中继。后续尝试时机由连接策略决定。传输途中断线需应用重连，不迁移或重放已有 TCP 字节流。Relay 仍负责在线授权，Relay 掉线时直连也会结束。

## 固定 IP 模式

适用于 Agent 已有可达单播 IP，例如直连 WireGuard 地址、可路由的 IPv6 或同一 LAN 的地址。Agent 每个会话临时绑定一个 UDP 端口。限制防火墙放行范围，避免对公网开放大段 UDP 入站。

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

令牌文件内容与 Agent 的 E2eToken 相同。配置仅用于新连接。客户端出现 QUIC direct (e2e) 时，业务帧使用 QUIC。出现 relay→站点名 时，业务帧使用中继。默认启动探测 ProbeAsync 检查中继路径并访问目标。要只走中继，设置 connectionMode 为 relay-only 后重启客户端，保留已有 E2E 令牌。

### 固定地址协商、回退与撤权

1. 原有 ClientConnect、Dial、AgentAttach 和 paired 不变。用户、站点、并发和目标检查仍在 Relay 执行。Client 在端到端加密的 Open 中声明可选字段 quic=1。旧版 Agent 忽略该字段。Agent 校验 Open 与 Dial.Target 一致且目标在本地白名单中。
2. Agent 在绑定地址创建单会话 QUIC 监听。它通过密封帧 0x41 发送地址、临时端口、临时证书 SHA256 指纹和一次性随机票据。Client 只拨本地配置的相同 IP。地址不一致时默认选择中继。每次只接受一条连接和一个双向流。
3. Client 校验临时证书指纹，随后才在 QUIC 上提交票据。Agent 验证票据后回复确认。双方尝试直连的预算各为 1500 ms。Client 在同一个端到端配对会话发送密封选择帧 0x42。Agent 等待选择最多 5 秒。未建立直连时默认可以选择原中继。证书、票据、权限或协议校验失败则结束此次尝试。
4. Agent 确认选择后只拨一次目标 TCP，并在配对通道上回复最后的 Status。业务帧继续端到端加密。直连的 QUIC 双向流沿用原有 WebSocket 二进制帧编码，无需 HTTP 升级，应用字节不经 Relay。数据通道中途断开时结束当前 TCP，避免重放。应用重连可重新协商。
5. 直连时双方仍在已配对的中继连接上每 10 秒交换一个存活字节，35 秒无响应或连接关闭就停掉数据泵。Relay 仍然管理活动会话。撤销用户权限导致原会话关闭，直连也随之结束。站点上的 Agent 注册连接与每条会话的中继连接相互独立。

## 验证

[集成测试](../tests/Veil.Tests/QuicFallbackTests.cs) 使用环回 Kestrel 和临时证书，比较传输 256 KiB 并回显前后的 Relay 计数，验证撤权与单端未配置的情况。可设置 VEIL_REQUIRE_QUIC=1 强制检查原生依赖，防止缺少 QUIC 时只验证了中继。

[Linux 实验](../scripts/mesh-lab.sh) 先在两个独立 NAT 后运行发布的程序，在创建任何 WG 接口之前校验 1 MiB 文件。依次阻断对端 UDP、QUIC 大包和 STUN，验证 WSS 兜底，恢复后验证新连接重新直连。两端改用原生 TLS 后再次验证直连、阻断 UDP 后的 TLS 回退和恢复。最后用 WG 探测地址传输文件，随后在 Agent 的 mesh 接口上丢弃 UDP，再用新连接经 WSS 传输相同文件并逐字节核对。CI 实验无法保证特定运营商线路的打洞成功率或实际带宽。
