# 形态 D 的接入、直连与回退

家庭与公司两端都能出站访问同一个 Relay 时，先按[反向中继指南](reverse-relay.md)配置用户、站点和目标权限。每端可以独立选协议。要让两个子网互通，可选 [VeilNet](veilnet.md) 或 [WG Mesh](mesh.md)。本页的 QUIC 直连只处理指定的 TCP 或 UDP 端口。WG 路由管理保留 WSS 要求。

## 原生 TLS 接入示例

将以下字段合并到 Relay 配置，保留现有 Users 和 Sites。替换证书路径和域名，确保证书受两端系统信任且主机名匹配。

```json
{
  "VeilRelay": {
    "Native": {
      "Tls": "0.0.0.0:8445",
      "Certificate": "/etc/veil/relay.pem",
      "PrivateKey": "/etc/veil/relay.key",
      "MaxConnections": 512
    }
  }
}
```

重启 Relay 并允许 TCP 8445。设置 Agent 的 `VeilAgent.RelayUrl` 和 Client 节点的 `server` 为 `tls://relay.example.com:8445`。连接可直接使用原生 TLS，双方无需经过 HTTP Upgrade。原有 Web 服务配置独立保留。

| 接入 URL | Relay 配置 | 说明 |
| --- | --- | --- |
| `wss://relay.example.com/api/v1/stream` | 原 Kestrel 或反向代理 | 沿用现有 HTTPS 入口 |
| `h2://relay.example.com/api/v1/stream` | 原 Kestrel（启用 Http2） | 标准 HTTPS 443 HTTP/2 全双工流（标准 `h2` ALPN，单连接多路复用） |
| `h3://relay.example.com/api/v1/stream` | 原 Kestrel（启用 Http3） | 标准 HTTPS 443 HTTP/3 全双工流（标准 `h3` ALPN，需 `libmsquic`） |
| `https://relay.example.com/api/v1/stream` | 原 Kestrel / 反向代理 | 同端口自动降级：`h3` → `h2` → `wss` |
| `tls://relay.example.com:8445` | Native.Tls | TCP 上的 TLS，使用 PEM 证书和私钥 |
| `quic://relay.example.com:8445` | Native.Quic | 需允许 UDP 8445，使用同一套证书配置，ALPN 为 veil-relay-1 |
| `tcp://127.0.0.1:9080` | Native.Tcp | 无 TLS 服务器身份校验，仅用于受信网络 |
| `ws://127.0.0.1:8080/api/v1/stream` | 原 HTTP 入口 | 同样仅用于受信网络 |

原生地址必须提供主机和端口，不带用户名、路径、查询或片段。三个监听项独立开启，缺省全部关闭。调整监听和证书需重启。MaxConnections 默认 512，包含原生连接及每条 QUIC 业务流的占用。单个 QUIC 连接最多 64 个入站双向流。并发会话可共享底层 QUIC 连接，每条流各自认证和撤权。原生帧使用四字节大端长度，最高位表示后续还有分片，单条消息上限 1 MiB。

**希望 UDP 不可用时仍能工作，建议两端都选 TLS 或 WSS。** 如果某端通过 QUIC 接入 Relay，封锁全部 UDP 也会切断这条中继。直连失败时回到原先配对的通道。配置了 [多中继](multisite.md) 的 VeilNet 可以在会话重建时重新选路，保持证书校验。

## 在原生 TLS 上启用打洞

参考[打洞配置与握手细节](quic-direct.md)。两端设置相同的独立 E2eToken 和各自可信的 IPv4 STUN 服务。令牌与 Relay 用户、站点密钥分开保存。以下字段合并到 Client 的已有节点，示例地址须替换。

```json
{
  "server": "tls://relay.example.com:8445",
  "connectionMode": "auto",
  "e2eTokenFile": "/etc/veil/office.e2e",
  "quicStun": "192.0.2.10:3478",
  "probeIntervalSeconds": 30
}
```

| connectionMode | 新会话行为 |
| --- | --- |
| auto（默认） | 有候选就尝试直连。开启后台探测时，探通前先用中继 |
| direct-only | 仍需 Relay 配对和在线授权。未建立直连时拒绝业务，旧 Agent 也不能把该请求当普通转发 |
| relay-only | 禁止直连和后台探测，适合回滚 |
| prefer-direct | 探测尚未成功时也主动尝试直连，失败可回退 |
| prefer-relay | 优先中继，当配对和端到端握手合计耗时达到 500 ms 时尝试直连。该阈值只反映建连耗时 |

- Client 依次考虑显式启用的 `quicIpv6`、固定 `quicAddress`、`quicAddresses` 数组前八项和 STUN。配置单一 quicAddress 时沿用旧行为，跳过 STUN。每次尝试一个候选，失败后轮换到下次尝试，成功后保留。只填写两端信任的地址。
- Agent 设置 `QuicIpv6` 后可从活动接口选择公网 IPv6，需允许到达该端的入站 UDP。固定 IP 由 Agent 的 `QuicListenAddress` 或 `QuicListenAddresses` 限定，列表用规范化 IP 文本。自动 IPv6 需两端显式开启。
- `probeIntervalSeconds` 默认 0，正值限制在 10–3600 秒。启用后启动时立即探测，消耗一次临时授权会话和并发额度。后台探测不会拨目标服务。常规启动检查 ProbeAsync 会检查目标，两者用途不同。
- 可在 Client 节点加 `quicStunCompare`，指向第二个可信 IPv4 STUN 地址。背景探测 STUN 候选时复用同一 UDP 套接字，调试日志输出 same、different 或 unknown。第二次观察不改变对端候选。不同映射可能降低打洞成功率，两次观察不足以判定 NAT 类型。
- 直连成功后，Relay 仍负责在线授权和撤权。中途断线需应用重连，已有流量不迁移、不重放。回滚时先将 Client 设为 relay-only，再按需切回原接入 URL，确认两端在线后移除不再使用的 Native 监听并重启。

## 转发 UDP 业务

在 Client 配置 `"local": "127.0.0.1:1053"` 和 `"remote": "udp://127.0.0.1:53"`。在 Relay 用户和 Agent 的 AllowedTargets 都加入同一个完整 UDP 地址，若启用站点白名单也需加入。必须配置独立 E2eToken。只接受规范数字 IP 和确切端口，TCP 规则、通配符和网段无法授予 UDP 权限。客户端限本机回环监听。

每个来源 IP 和端口独立建会话，最多 32 个来源，每个队列容纳 8 个报文，过载丢弃新报文。单报文最多 65507 字节，空闲 60 秒清理，Agent 配了更短的空闲时间时使用较短值。报文通过可靠流逐条加密，保留边界。丢包重传可能增加等待时间，当前未使用 QUIC DATAGRAM。

## 防探测与真实站点回落

默认情况下，普通 HTTP 请求访问隧道路径返回 `400 Bad Request`，独立 `Veil.Relay` 暴露 `/health`。与真实网站共用入口时，可开启以下向后兼容选项：

- **形态 A/B/C（`Veil:*`）**：设置 `FallbackToNextMiddleware: true`。使用 `UseVeil()` 时，非 WebSocket 请求会继续落到后续中间件（例如 `Veil.Edge` 的 YARP 反代）。`Veil.Edge` 示例默认启用此选项，并支持在配置了 `VeilRelay:Sites` 或 `VeilRelay:Users` 时同端口挂载形态 D 中继。
- **形态 D（`VeilRelay:*`）**：
  - `FallbackToNextMiddleware: true`：宿主内嵌使用 `UseVeilRelay()` 时，非 WebSocket 请求透传给后续站点/反代。
  - `FallbackUrl: "http://127.0.0.1:8080/"`：独立 `Veil.Relay` 进程内置轻量反向代理，将非隧道 HTTP 请求与未匹配路径透明转发到指定上游站点（上游不可达时返回干净的 `502 Bad Gateway`）。
  - `ExposeHealthEndpoint: false`：关闭 `/health` 端点，避免暴露固定健康检查指纹；同时启用 `FallbackUrl` 且未设置 `AdminToken` 时，`/admin/sites` 也会透传给上游站点。

## 指纹治理与流量特征选项（v2）

所有选项默认保持 v1 行为，可按需开启且与旧版 v1 客户端向后兼容：

- `Padding`：`None`（默认 v1）、`Random`（握手与帧长随机填充）、`Bucket`（按 64/128/256/512/1024/1408 字节分桶填充）。
- `StreamContentType`：HTTP/2 与 HTTP/3 全双工 POST 流的 `Content-Type`（默认 `application/octet-stream`，服务端与客户端需一致，例如 `application/grpc`）。
- `CustomHeaders`（Agent / Client）：附加合法请求头（自动过滤 `Host`、`Connection`、`Transfer-Encoding`、`Content-Length`、`Upgrade`、`Content-Type` 等受控头）。
- `HeartbeatJitterPercent`（Agent）：心跳间隔随机抖动百分比（`0..50`，默认 `0`）。

## 复现验证

运行 [CI](../.github/workflows/mesh.yml) 或在具备 .NET 10 和 QUIC 支持的环境执行以下命令。

```sh
VEIL_REQUIRE_QUIC=1 VEIL_BENCHMARK=/tmp/veil-bench.log dotnet test Veil.sln -c Release
cat /tmp/veil-bench.log
```

[回显测试](../tests/Veil.Tests/QuicFallbackTests.cs)在已建连接上校验数据，输出 25 次 32 字节往返的 p50、p95，以及 4 MiB 载荷字节数除以完整发送和回显时间。各项均为本机回环样本，无法预测家庭和公司之间的带宽。检查业务是否绕开 Relay，应同时看两端的 QUIC punched 日志与 Relay 转发字节增量。另有 [Linux 双 NAT 实验](../scripts/mesh-lab.sh)验证 WSS 和原生 TLS 两种方式下的文件完整性与故障恢复。
