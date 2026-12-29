# VeilNet 双站点 IPv4 组网（实验性）

在家庭和公司各放一个网关。家庭运行 Veil Client，公司运行 Veil Agent。两端都向同一个 Relay 发起连接，组网后两边均能主动访问对方。使用现有的 [Relay 部署与证书配置](relay-transports.md)，不需要 WireGuard 或公网入站 TCP 端口。示例中的 Relay 使用原生 TLS，即使 UDP 被封锁，授权和中继也能继续工作。

| 项目 | 家庭 Client | 公司 Agent |
| --- | --- | --- |
| 虚拟网卡 | veil0 | veil0 |
| 虚拟地址 | 10.88.0.1/32 | 10.88.0.2/32 |
| 本地业务网段 | 192.168.10.0/24 | 192.168.20.0/24 |
| 对端业务网段 | 192.168.20.0/24 | 192.168.10.0/24 |
| 假设的网关 LAN 地址 | 192.168.10.5 | 192.168.20.5 |

本页使用静态单对端。[多站点部署](multisite.md)支持多个对端、受限动态路由和备用中继。只转发经过双方授权的 IPv4 单播报文，支持 ICMP、TCP、UDP。没有二层桥接、广播发现、IPv6 内层包、默认路由或自动分配地址。外层仍可选固定 IPv6 候选。要求同一组网的端点与 Relay 一起升级。

## 运行条件

Linux ARM64、x64 和 OpenWrt 的自包含包、服务和回滚步骤见[网关部署指南](gateways.md)。

- Linux x64 或 arm64 需要可用的 /dev/net/tun、iproute2 和设置网络接口的权限（通常为 CAP_NET_ADMIN）。已有的普通 Agent 服务可能没有该权限。优先使用隔离的网关进程，保留原来的服务和管理链路。
- Windows 需要管理员权限，在 Client 和 Agent 的程序目录分别放入架构匹配的[官方 Wintun](https://www.wintun.net/) 的 wintun.dll。只需虚拟网卡驱动，未捆绑驱动或 WireGuard 客户端。确保普通用户不能写程序目录、辅助程序、DLL 或服务配置。
- .NET 10 负责控制面、网卡和可靠流。启用两端的 Datagrams 并将 veil-dgram（Windows 带 .exe）放到各自程序目录，即可使用独立的 QUIC DATAGRAM。它与父进程通过私有管道交换数据。Relay 无需辅助程序。缺少该文件或在 Linux 上无执行权限时，预检返回 3，运行时尝试 .NET QUIC 可靠流，需平台支持和 Linux libmsquic。直连不可用时默认回到中继。
- 在装有 .NET 10 SDK 与 Go 1.26 的构建机上运行下面的命令。第一条生成现有的 x64 发布包并添加辅助程序。也可只用第二条命令为当前平台构建辅助程序，将产物复制到两端。不要把未核实的二进制放进高权限进程目录。

```sh
VEILNET=true bash scripts/publish-reverse-relay.sh
go build -C tools/veil-dgram -mod=readonly -trimpath .
```

## 配置

确保两地地址不重叠，虚拟 IP 和对端网段不覆盖本地、Relay、STUN 或运维链路。不要让现有 WG 和 VeilNet 同时声明同一条路由。首次测试将两端的 LocalSubnets 和 RemoteSubnets 都设为空数组，先验证虚拟 IP，再给测试网段开通路由。

三个示例请替换所有占位符。单独生成用户、站点、端到端三个不同的高强度随机令牌，端到端令牌仅放在两端。配置文件限制为服务身份可读。示例 192.0.2.10 是文档地址，必须换成可信、实际可达的 IPv4 STUN 服务。两端无需使用同一个 STUN 服务。

### Relay

合并到现有 VeilRelay 配置，保留原来的用户、站点和证书。Relay 用户和站点、Agent 的 AllowedTargets 都必须显式包含同一条 `net://office`。普通 TCP、UDP、星号和 CIDR 规则无法授予组网权限。建议每对网关使用独立的站点和用户。

```json
{
  "VeilRelay": {
    "Users": [{
      "Name": "home", "Token": "<user-secret>",
      "AllowedSites": ["office"], "AllowedTargets": ["net://office"]
    }],
    "Sites": [{
      "Id": "office", "Token": "<site-secret>", "AllowedTargets": ["net://office"]
    }]
  }
}
```

### 公司 Agent

```json
{
  "VeilAgent": {
    "RelayUrl": "tls://relay.example.com:8445",
    "SiteId": "office", "Token": "<site-secret>", "E2eToken": "<private-e2e-secret>",
    "QuicStun": "192.0.2.10:3478", "AllowedTargets": ["net://office"],
    "VeilNet": {
      "Interface": "veil0", "Address": "10.88.0.2", "Peer": "10.88.0.1",
      "LocalSubnets": ["192.168.20.0/24"], "RemoteSubnets": ["192.168.10.0/24"],
      "Mtu": 1120, "Datagrams": true
    }
  }
}
```

### 家庭 Client

```json
{
  "nodes": {
    "office": {
      "server": "tls://relay.example.com:8445", "site": "office", "user": "home",
      "token": "<user-secret>", "e2eToken": "<private-e2e-secret>", "remote": "net://office",
      "quicStun": "192.0.2.10:3478", "connectionMode": "auto",
      "probeIntervalSeconds": 30, "reconnect": true, "reconnectDelay": 3,
      "veilNet": {
        "interface": "veil0", "address": "10.88.0.1", "peer": "10.88.0.2",
        "localSubnets": ["192.168.10.0/24"], "remoteSubnets": ["192.168.20.0/24"],
        "mtu": 1120, "datagrams": true
      }
    }
  }
}
```

在公司启动 `veil-agent --config agent.json`，看到站点上线后在家启动 `veil --config veil.json office`。该节点无需 local 端口。日志出现 VeilNet active 或 VeilNet veil0 active 后，在家 ping 10.88.0.2，在公司 ping 10.88.0.1。若防火墙默认阻止入站 ICMP，只对授权对端和测试接口添加必要规则。

## 路由和防火墙

- 虚拟网卡只在端到端握手和地址计划核对成功后创建。Agent 只采用本地配置。两端 Address 与 Peer、LocalSubnets 与 RemoteSubnets 必须互为镜像，每侧最多 16 个互不重叠的 RFC 1918 私网前缀。MTU 必须相同。网卡命名使用字母开头的 1–15 位 ASCII 字母、数字、短横线或下划线。
- 程序只给新接口配置本地 /32、对端 /32 和远端业务路由。不会修改系统默认路由，不自动开启 IP 转发、NAT 或放宽防火墙。退出时释放接口及其路由，会话失效时默认立即释放。先核查地址、已有策略路由和静态路由冲突。
- 其他 LAN 主机也需要访问时，在两个网关上启用受控 IPv4 转发，同时设置双向转发规则。家庭主路由添加到 192.168.20.0/24 经 192.168.10.5 的路由，公司主路由添加到 192.168.10.0/24 经 192.168.20.5 的路由。若 Veil 所在网关本身就是主路由，可直接使用其接口路由。
- 网段授权允许整个前缀内的源地址及所有 IP 协议。不要把它当单机身份认证。限制敏感端口、管理面、来源和跨网转发范围，必要时使用 /32 与主机防火墙。对端包在写入网卡前检查 IPv4 基本头、长度、源和目的范围。不转发 IP 选项。

## 发送速率

上传文件时若同时出现远程桌面卡顿、SSH 回显慢，先测两个方向各自的可用上行。记录空闲和满载时的往返延迟、未回次数和实际接收速率。再按方向设置发送速率。

1. 在发送端现有的 `veilNet`（Client）或 `VeilNet`（Agent、直连 Server）对象中加入 `"SendRateKbps": 24000`。这个例子对应可用上行 32 Mbit/s 的实验链路。两地带宽不同时分别设置。只改家里的 Client，仅影响从家里发出的包。
2. 取值为 0 或 64–10000000，单位为十进制 kbit/s。默认 0 表示不额外限速。设置作用于本端每条隧道的所有 IP 包，包括 TCP 确认包。多个隧道共用出口时需要分别预留带宽。配置不参与对端协商，直连与中继切换后仍生效。
3. 外层传输、确认和重传还会占用带宽。可从实测上行的 70% 左右开始，在同样负载下逐步增减。窄带或小包多时通常要多留余量。每次调整后重建连接，对照交互延迟、吞吐和丢包。移除此项或改为 0 后重建连接即可取消限速。

设置速率后，发送端按内层 IP 包的字节数调节节奏，允许很短的突发。等待大包期间，已有余量足以发送的新流可以提前获得发送机会。持续有新流时，积压的流也会轮到。轮到某条积压的流时，连续的小包可合计发送至多 512 字节，超过 512 字节的大包单独占一轮。上下行带宽悬殊时，较快方向的传输也会占用较慢方向的带宽来发送确认。若一个方向降速，需同时检查另一个方向的延迟、吞吐和丢包。端点只合并已经排队的数据，单包无需等待凑批。每个包保留原有帧边界及认证方式。

## 故障、性能与回滚

- **HTTP/3 中继保活**。开启自动重连后，客户端和 Relay 会在配对时协商保活。仅对实际使用 HTTP/3 的中继网络连接生效。Agent 也会为自己的 HTTP/3 数据连接单独请求确认，避免在重试后仅有控制连接收到心跳。协商成功的一端每 10 秒检查一次，上一周期没有发包且队列为空时发送一个空帧。Relay 就地丢弃探测帧，不转发给对端，也不重置 `VeilRelay.IdleTimeout`。
  旧客户端或旧 Relay 沿用原行为。旧 Agent 仍能连接，但若它的控制连接和数据连接分开，空闲的数据连接仍可能超时。建议三端一起升级。
- `QUIC punched DATAGRAM` 表示打洞后走数据报，`QUIC direct DATAGRAM` 表示固定地址或 IPv6 直连，`stream` 表示可靠 QUIC 流，`via relay` 表示中继。配对和撤权需要 Relay 在线。直连使用端到端传递的临时证书指纹与一次性票据认证。数据报由 QUIC TLS 保护，允许丢失和乱序。可靠流继续使用 Veil 密封帧。
- MTU 可选 576–1150，默认 1120。限制为 1200 字节 QUIC 外层载荷留出空间。保留路径 MTU 发现所需的 ICMP。远端网关 Linux 可用 `ping -M do -s 1092 10.88.0.1` 核验 1120 字节内层 MTU。
- 发送队列默认最多 128 个 IP 包（`SendQueueCapacity` 可选 8–512）。读取缓冲区按需分配，最多为队列上限加一个。不限速的可靠流按入队顺序发送，队满丢弃新包。
- QUIC 数据报或已设置发送速率的隧道按流轮转发送，同一流内保持出队顺序。流按源地址、目标地址和协议划分，未分片的 TCP 与 UDP 包还区分端口。队满时，尚无排队数据的流可以替换积压最多的流中最早的未发包，但不能取走该流的最后一个包。排队流数超过容量的一半时停止替换。其他队满情况均丢弃新包。
- `EnableRelayBurstWait` 默认关闭。Client 或 Agent 单独启用后，经 Relay 转发的发送队列首次满时会开始等待。同一轮突发共享 16 毫秒，期间取得可用缓冲区就继续发送。窗口结束后仍无空位就按上述队满策略处理。读取线程取用后若空闲缓冲区达到队列上限的一半，下一次队满可重新等待。这项本地设置不参与路由协商，对 QUIC 直连流和 DATAGRAM 无效。短暂停顿时可能减少丢包，持续突发时可能增加丢包或排队延迟。
- VeilNet 的 auto 在启动时直接试连。直连断开后以 reconnectDelay 为初始间隔重建，打洞失败可走中继。probeIntervalSeconds 为正时，auto 或 prefer-direct 在中继期间定期探测，需额外一个并发名额。同一候选连续成功两次才重建会话，失败或换候选会重新计数。默认切换期间网卡和路由会短暂消失，可[设置 InterfaceHoldSeconds](operations.md#切换与性能) 在重连期间短时保留接口，已有 TCP 连接可能中断。对于不允许走其他路径的目标，另用防火墙限制出口。
- 重连初始延迟至少 250 毫秒。连续失败或会话不足 30 秒即断开时，重试间隔逐步加倍，加入最多 20% 的随机缩短。上限为 60 秒或设置的更长初始延迟。稳定 30 秒或主动回切后恢复初始值。
- 每分钟和会话结束时记录本端 IP 层累计包数和字节数。tx 表示已提交给传输层，rx 表示成功写入虚拟网卡。dropOutbound 与 dropInbound 包括不满足源、目的、头部或长度检查的报文。queueFull 记录本地队满丢包总数，其中被新流替换的包数另记为 flowReplaced。deviceBusy 表示网卡拒绝写入。queueWaits 和 queueResumed 分别统计尝试等待和等到缓冲区的次数。这些计数无法代表公网丢包率。
- 临时停用直连可将 connectionMode 改成 relay-only 并重启 Client。direct-only 禁止中继业务数据。要撤销组网，可从 Relay 用户或站点移除精确授权，停止对应的 Client 和 Agent，检查接口和路由消失，再恢复原来的静态路由、转发和防火墙设置。
- **形态 C 直连公网 443 模式**：除形态 D 中继外，现已支持通过 `Veil.Server` / `Veil.Edge` 的 `Veil:VeilNet`（或 `Veil:NetworkPeers`）配合 `AllowedTargets: ["net://office"]` 直接提供受控 RFC 1918 私网三层互联（可共用 `h2://`、`h3://`、`https://` 或 `wss://` 及真实站点回落）。在 Client 省略 `site`/`user` 并使用共享 `token` 即可发起直连。
- **与 WG Mesh 协同兜底**：在 `VeilNet` 配置中设置 `"RouteMetric": 500`（范围 `0..10000`），使远端 `LocalSubnets`/`RemoteSubnets` 路由安装为 `metric 500`，自然让位于内核 WireGuard `mesh` 的 `metric 42`；同时将 WG Mesh 的 `FallbackInterfaces` 设为 `["wg1", "veil0"]`，UDP 畅通走直连，UDP 被封自动落到 HTTPS 443 伪装隧道保活。
- [集成实验](../scripts/mesh-lab.sh) 在独立网络命名空间中创建两个 NAT、两个网关和两台 LAN 主机，在创建 WG 接口前测量两地 ping、五次 16 MiB TCP 下载、限速下载期间的反向 ICMP、UDP 边界以及两轮直连中断与恢复。CI 数据只适合验证代码行为和建立实验基线。Windows CI 使用系统真实 Wintun 驱动，跨网关链路实验在 Linux 运行。
