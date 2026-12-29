# Linux 双站点 WireGuard 直连实验

本功能默认关闭。Veil 负责交换地址和选择路由。Linux WireGuard 负责握手、加密与传输。两端都需要能访问同一台运行 Veil.Relay 的 WireGuard 中继。中继从本机内核读取 UDP 映射，不使用 WSS 客户端端口。无需 DHT。

先测试独立的探测地址。只有双向探测成功且连续稳定后，再用单个隔离的 IPv4 业务子网验证切换。不要用正在远程维护网关的链路做首次试验。

## 1. 准备拓扑

下文地址仅为示例。每个接口单独生成密钥，私钥只留在所属主机。Mesh 使用新的 WG 接口，保留原有 wg0 业务中继。新接口内的探测 Peer 与该接口的中继 Peer 共用 UDP 端口。不能把 wg0 的映射复制给另一个接口。

| 项目 | 东站 east | 西站 west | 中继 hub |
|---|---|---|---|
| mesh 接口 | 10.221.0.1/24 | 10.221.0.2/24 | 10.221.0.254/24 |
| 业务网段 | 10.60.1.0/24 | 10.60.2.0/24 | wg0 已能双向转发 |
| 对端探测 Peer 的 AllowedIPs | 10.221.0.2/32 | 10.221.0.1/32 | 两个站点各自的 /32 |

- 新接口在中继上监听可达的 UDP 端口，例如 51900。站点将中继 Peer 的 Endpoint 指向该端口，AllowedIPs 只含 10.221.0.254/32，PersistentKeepalive 可设 25。确认两端能 ping 通该地址。
- 站点预先配置对方的 mesh 公钥和探测 /32，留空 Endpoint。Agent 不分发私钥，不创建接口，不启用 IP 转发。用 wg-quick 管理 mesh 时设置 `Table = off`，由地址生成探测网的直连路由。勿启用 SaveConfig。
- 保证时钟同步，允许探测地址间的 ICMP、两地正常的 UDP 出站及其回复。受限 NAT、UDP 封锁或多出口策略均可能使直连失败。
- Linux 需要 /usr/bin/wg、/usr/bin/ping 和 /usr/bin/ip。进程需要访问本网络命名空间的 WireGuard，通常涉及 CAP_NET_ADMIN。给面向公网的程序增加该能力会扩大权限，建议隔离运行独立 Mesh 实例，限制控制入口。沿用原服务用户时需单独核实权限。Agent 需要具备 ICMP 探测权限。
- 先在中继运行 `veil-agent wg-status mesh`。命令仅读取 endpoints 和 latest-handshakes，打印行号、地址族、握手 Unix 时间及状态。missing 表示无可用地址，never 表示没有握手，stale 表示时间异常或超过 180 秒。fresh 仅代表候选可用。

## 2. 配对

将以下字段合入独立 Relay 的配置。部署时替换所有占位符，配置受信任的 TLS 证书，使用独立随机站点令牌。Mesh 无需创建任何形态 D 用户。

```json
{
  "VeilRelay": {
    "Sites": [
      { "Id": "east", "Token": "<east-token>", "WgPublicKey": "<east-mesh-public-key>" },
      { "Id": "west", "Token": "<west-token>", "WgPublicKey": "<west-mesh-public-key>" }
    ],
    "Mesh": { "Interface": "mesh", "Pairs": [{ "A": "east", "B": "west" }] }
  }
}
```

东站 Agent 配置如下。西站交换站点名、令牌、对端公钥和探测地址。必须使用能校验证书的 wss，不能开启 Insecure。

```json
{
  "VeilAgent": {
    "RelayUrl": "wss://relay.example.org/api/v1/stream",
    "SiteId": "east",
    "TokenFile": "/etc/veil/east.token",
    "Mesh": {
      "Interface": "mesh",
      "Links": [{ "PublicKey": "<west-mesh-public-key>", "Probe": "10.221.0.2" }]
    }
  }
}
```

1. Relay 仅向已认证且声明 Mesh 能力的 Agent 发送 0x30 候选列表。每 5 秒刷新一次，租期最长 18 秒。配对只授权双方交换公钥对应的地址，A–B 和 B–C 不会自动授权 A–C。每站最多 32 条直连。
2. Agent 仅操作本地固定公钥且 AllowedIPs 匹配的探测 Peer。它更新 Endpoint，并在指定接口 ping 对端，再确认 WG 握手。两端独立发包，不要求严格同时。
3. 两端日志均出现 directReady=True 代表连续三次探测成功。无 Subnet 时始终保持业务走原路。故障排查可在本机核对 `wg show mesh endpoints` 和 `wg show mesh latest-handshakes`，公开日志请隐藏地址和公钥。

## 3. 可选的业务路由

只支持主路由表中的 IPv4 私网 /16 到 /30。每条链路一个非重叠网段。两端先确认已有相同前缀的路由经由 wg0，直连设备路由、无下一跳、metric 大于 42。例如东站运行 `ip -4 route show exact 10.60.2.0/24`，应看到 dev wg0 metric 500。默认 metric 0 不满足要求，此时只探测。不要把公网 Endpoint、控制地址、管理网或本地 LAN 放入远端业务前缀。

1. 预留 mesh 接口的 protocol 242、metric 42 给 Veil。配置服务退出清理后再启用。以 systemd 为例，东站可在专用 Agent 的 [Service] 中添加以下两行，西站替换为相反的子网。每个链路配置一对。进程遭 SIGKILL 时也需要由服务管理器清理路由。

```ini
ExecStartPre=-/usr/bin/ip -4 route del 10.60.2.0/24 dev mesh metric 42 proto 242
ExecStopPost=-/usr/bin/ip -4 route del 10.60.2.0/24 dev mesh metric 42 proto 242
```

2. 双方各自给直连 Peer 的 AllowedIPs 增加对方的业务网段，保留探测 /32。核实转发、防火墙和回程，考虑切换期间短暂的路径不对称。原 wg0 需要保持在线。只允许计划中的主机和服务。
3. 设置 VeilAgent.Mesh.FallbackInterface 为 wg0。在东站 Links[0] 增加 Subnet 为 10.60.2.0/24，西站填 10.60.1.0/24。直连健康后只添加 metric 42 的首选路由。连续两次探测失败、租期失效、控制通道断开或 Agent 正常退出时撤回该路由。不会清除旧 Peer 或覆盖原路由。
4. 两侧分别检查 `ip route get 10.60.2.2`（西站换目标）并比对两个接口的 `wg show mesh transfer` 和 `wg show wg0 transfer`。从 LAN 设备双向 ping，再对授权测试机运行 iperf3 正反向测速。小包成功无法保证大包正常，另查 MTU、丢包与 CPU。
5. 撤回时先停 Agent 并确认原路径恢复，必要时执行上面的精确删除命令。移除 Mesh 配置和测试 Peer。撤销配对只停止地址租约和首选路由，绝不会主动销毁系统中预配置的密钥。要彻底撤销访问还须撤销对应 WG Peer 和防火墙授权。无法保证已有 TCP 会话在切换时无感。

## 4. 与 HTTPS 443 VeilNet 协同兜底（可选）

当跨站公网可能遇到 UDP 封锁或限速时，可在保留 `mesh`（`metric 42`）作为 P2P 直连主通道的同时，将 `VeilNet`（`h2://`、`h3://` 或 `https://` 自动降级）配置为 `RouteMetric: 500` 的 HTTPS 443 伪装兜底通道：

```json
{
  "VeilAgent": {
    "Mesh": {
      "Interface": "mesh",
      "FallbackInterfaces": ["wg1", "veil0"],
      "Links": [
        { "PublicKey": "<peer-pubkey>", "Probe": "10.221.0.1", "Subnets": ["192.168.121.0/24"] }
      ]
    }
  }
}
```

- `FallbackInterfaces` 允许同时列出多个合法兜底接口（兼容原单数 `FallbackInterface`）。只要主路由表中存在任意一个指定兜底接口且 `metric > 42`（如 `veil0 metric 500`），`mesh metric 42` 即可按探测状态安全安装/撤回。
- OpenWrt 上验证：`ip -4 route show exact 192.168.121.0/24` 应同时看到 `dev mesh proto 242 metric 42`（主）和 `dev veil0 metric 500`（备）。
- 回滚：停用 `veil0` 服务或从 `FallbackInterfaces` 移除 `veil0` 并重启独立 `veil-mesh-agent`，原有 `wg1`/`wg2` 链路保持不变。

## 5. 复现实验

在一次性 Ubuntu 运行器执行 [Mesh Linux 工作流](../.github/workflows/mesh.yml) 中的发布与测试步骤。[实验脚本](../scripts/mesh-lab.sh) 在独立网络命名空间中创建两台局域网主机、两台网关、两台 NAT 和一台中继。测试会模拟丢包、控制中断并验证两端实际路由。不要在生产机运行实验脚本。
