# VeilNet 多站点与多中继部署（实验性）

[双站点](veilnet.md) 的静态配置仍可用。本页给出 Linux 三站点示例。三条点对点链路组成全互联，每条链路可分别打洞或使用中继。通信双方各自校验密钥与前缀。无需 WG 或 WSS。保留独立管理通道，先在与现有网络不重叠的地址上试运行。

| 链路 | 发起端 Client | 接受端 Agent | TUN | 虚拟地址 |
| --- | --- | --- | --- | --- |
| home-office | 家庭 | 公司 | v1 | 10.88.1.1 ↔ 10.88.1.2 |
| home-lab | 家庭 | 实验室 | v2 | 10.88.2.1 ↔ 10.88.2.2 |
| office-lab | 公司 | 实验室 | v3 | 10.88.3.1 ↔ 10.88.3.2 |

每条边由一端发起，接通后双方都可主动访问。家庭仅运行一个 Client，公司同时运行 Client 和 Agent，实验室仅运行一个 Agent。站点和边由管理员配置，不自动发现邻居，不把第三站点作为转发跳板。增加站点需为新增的边各分配独立地址、接口、凭据和精确授权。

## 生成并分发配置

在受信任的 Linux 机器上使用 Python 3.10+，从仓库根目录执行。以下域名和 STUN 文档地址必须先替换。程序只写入新的本地目录，拒绝覆盖。每次生成都会产生全新随机密钥。

```sh
python3 deploy/multisite/init.py /secure/veil-trial \
  --primary tls://one.example.com:8445 \
  --secondary tls://two.example.com:8445 \
  --stun 192.0.2.10
```

默认只连虚拟地址。若已规划好三个测试网段，可以在首次生成时附加 `--lans 192.168.10.0/24 192.168.20.0/24 192.168.30.0/24`，依次对应家庭、公司、实验室。检查各端本地接口、现有路由、策略路由、管理网段和 Relay 解析地址。不能让 WG 和 VeilNet 接管同一前缀。生成器预留 10.88.0.0/16。

1. 两台独立的 Relay 使用相同的用户与站点 ACL。把 `relay-acl.json` 的 Users、Sites 分别合并到已有 VeilRelay 配置，保留其他授权。各自配置 [Native.Tls 监听和证书](relay-transports.md)，限制管理接口，端点必须验证主机名。Relay 不接收 E2E 密钥。
2. 各站点只接收自己的子目录。将其中的 client.json 或 agent.json 安装到 /etc/veilnet，目录由 root 控制并设 0700，文件 0600。不要把生成目录放进仓库、制品或公开日志。每条边独立轮换用户密钥、端到端密钥，站点密钥分别与两台 Relay 同步。
3. 从[对应架构的包](gateways.md)解压，将角色的 bin 目录连同原生库和 veil-dgram 放在 /opt/veilnet-client/bin 或 /opt/veilnet-agent/bin。目录和所有文件必须由 root 控制，不允许普通用户写入。保持可执行权限。网关、客户端与 Relay 一起升级。

## 路由和访问控制

- Client 使用 `nodes` 下的独立节点，执行 `veil --config /etc/veilnet/client.json up`。Agent 设置 `VeilAgent.NetworkPeers` 数组，每个元素含 `Target`、`E2eToken` 和 `VeilNet`。最多 32 个，不能与旧的单一 VeilNet 同时设置。目标要在 Agent 和两台 Relay 的站点、用户侧精确授权，形如 `net://home-office`。
- 接口名、虚拟地址和导入范围不能冲突。同一个 LAN 可向多个对端发布。Client 与 Agent 混合部署时，分别检查两个进程的配置，跨进程的冲突要在部署前人工核对。
- 两端启用 `DynamicRoutes` 后，LocalSubnets 是本端发布列表，RemoteSubnets 是本地允许导入的最大范围。默认拒绝未列出的前缀。双方通过端到端加密会话交换发布列表，检查虚拟地址、MTU、规范私有 IPv4 CIDR、范围和重叠。每边最多 16 条。任一项越界会拒绝整条链路。允许的 /24 可接收其中的 /25，不能接收覆盖它的 /23。
- 修改发布列表后重新建立对应会话。Agent 重载配置会重新注册，该进程所属的网络连接会重建。Client 需重启。已接收的前缀用于接口路由和双向包过滤，断线关闭 TUN 时撤回。未发布的许可范围不安装路由。关闭 DynamicRoutes 时保持原双端镜像校验，不能一端动态、一端静态。
- 接入实际 LAN 时按[转发说明](veilnet.md#路由和防火墙)配置双向回程路由、IPv4 转发及最小化防火墙规则。默认拒绝 TUN 之间转发，限制来源和管理端口。防止掉线期间业务走默认出口。程序不会为你调整这些规则。

## 中继容灾与质量记录

Agent 使用 RelayUrl 和 AdditionalRelays，Client 在各节点使用 server 和 additionalRelays。主地址外最多加三个不同地址。使用相同的受信任管理域和 ACL。不允许从 TLS、WSS 或 QUIC 主地址降级到 TCP 或 WS。多中继不支持跳过证书校验或旧版 WG Mesh 控制模式。单地址可省略附加列表。

Agent 并行注册，重试各自独立，共享 MaxSessions。每个 Client 节点先并行验证各条路径的中继认证、配对和对端路由确认。探测不打开 TUN，不转发业务。每条探测临时占用一个会话名额，Agent 和 Relay 要为业务、并发探测、直连回切预留空间。用户、站点或 Agent 的并发限额太低会导致探测失败。

当前实现会等待所有候选的测量结束。单次测量的时间预算取客户端 `connectTimeout` 的秒数，并限制在 1 至 5 秒。某个备用中继接受连接后一直没有回应时，首条可用路径也可能等待这段时间。比较日志中的 `pairMs` 与实际启动耗时，再判断是否存在慢候选。不要只根据 `pairMs` 推断业务恢复时间。

- 日志 pairMs 是整次配对耗时，包含建连和端到端确认。ewmaMs 采用 70% 历史值与 30% 新值。该值不代表公网 ping 或吞吐。重建时优先选择探通且近期未断开的低延迟路径。异常断开的路径降低优先级两轮。
- 自动重连时每 30 秒测量一次。当前中继连续两轮失败且另有通过验证的候选才主动重建。明确断线会直接进入重连退避。不会因几毫秒优势频繁迁移。若原中继恢复且现有连接健康，保留现有连接。
- direct-only 只允许直连业务，relay-only 只走中继，auto 优先打洞。即使已直连，授权仍依赖中继。中继失效后要在可用节点重新授权，默认会重建 TUN 和路由，可[设置短时保留](operations.md#切换与性能)。现有 TCP 仍可能断开。

## Linux systemd 试运行

仓库 `deploy/multisite` 下有两份服务模板。只安装本机需要的角色。需要 /dev/net/tun、iproute2 和可用的系统 CA。服务以 root 启动，能力范围限制为 CAP_NET_ADMIN，使用独立的运行时目录。以下以家庭 Client 为例。先启动两台 Relay 和两端 Agent，再启动 Client。

```sh
unit=veilnet-client.service
systemd-analyze verify "deploy/multisite/$unit"
test ! -e "/etc/systemd/system/$unit" && install -m 0644 "deploy/multisite/$unit" /etc/systemd/system/
systemctl daemon-reload
systemctl start "$unit"
journalctl -u "$unit" -n 80
ip -4 route show
```

如同名服务已存在，先核对已有部署，避免启动错误版本。检查日志的 selected relay、active via、healthy、queueFull、deviceBusy。先从两端分别 ping 三对虚拟地址，确认每条路由只出现一次，再从授权 LAN 测试。验证一台 Relay 下线及恢复，限制在隔离实验环境。确认后再按需启用开机启动。以上单元仅适用于 systemd。OpenWrt 的 procd 模板也支持多对端预检和 Client up，见[运维指南](operations.md)。

撤回时先保留 WG 管理访问，停止并禁用试运行的服务，检查 TUN 和路由已消失，再撤回手工配置的转发和防火墙规则，恢复原配置、程序和服务。最后从两台 Relay 移除不再使用的试运行授权。

```sh
systemctl disable --now veilnet-client.service
ip -4 route show
```

## 长稳验收

Mesh Linux 的 multisite 作业默认持续负载 300 秒，手工触发时可选择 1 至 14400 秒。也可在一次性 Ubuntu 24.04 测试机上用 .NET 10 SDK、Go 1.26、Python 3、OpenSSL、iproute2、ping、curl 和可用 TUN 运行。对照测试还需要 wireguard-tools 和内核 WireGuard 支持。脚本以 root 创建临时网络命名空间，限在已审查代码的隔离机器使用。

```sh
out=$(mktemp -d)
dotnet publish src/Veil.Relay -c Release -o "$out/relay"
dotnet publish src/Veil.Agent -c Release -o "$out/agent"
dotnet publish src/Veil.Client -c Release -o "$out/client"
go build -C tools/veil-dgram -mod=readonly -o "$out/agent/veil-dgram" .
cp "$out/agent/veil-dgram" "$out/client/"
sudo python3 scripts/multisite-lab.py "$(command -v dotnet)" "$out/relay" "$out/agent" "$out/client" 3600
```

测试先用临时 TLS 证书和 `manage.py` 生成的三版配置验证轮换与撤销。首版检查三条链路六向互访。第二版轮换一条链路和一个站点的凭据，检查 Relay 拒绝旧凭据、其他接口保持不变，再用新配置恢复连接。第三版撤销该链路，核对退役角色和剩余路径。临时证书仅供测试进程使用。

随后验证三条直连链路、动态路由及双 Relay 切换，持续负载阶段保留两条 direct-only 和一条 relay-only。各站点先在本机确认 HTTP 测试文件可访问，再开始计时。每轮并发传送六个 1 MiB 文件并逐字节校验，轮次间隔一秒。每约 120 秒启动备用中继并停掉当前中继，切换期间暂停发起新一轮，验证恢复后继续传输。

每十轮采集三个端点命名空间的进程数、RSS 合计和文件描述符数，包含辅助进程和测试 HTTP 服务。末次相对首次增长超过 2 个进程、96 个描述符或 384 MiB 会失败。阈值用于发现明显异常，不能证明无泄漏。CI 在单机使用虚拟网桥和固定地址，双 NAT 验证由单独的 mesh-lab.sh 提供。实机启动、真实跨网延迟与多日稳定性另行验收。
