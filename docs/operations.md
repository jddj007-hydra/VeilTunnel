# VeilNet 运维与切换验证

适用于实验性 IPv4 组网。先保留现有 WireGuard，另选不重叠的虚拟地址，仅用测试主机的 /32 路由试运行。避免两个隧道同时接管同一业务网段。保留独立的远程管理和回退通道。

## 查看一台网关

建议按以下顺序排查。检查命令和运行中的进程要使用同一份配置及相同的令牌来源。

| 要确认的事实 | 检查方式 | 结果的限制 |
| --- | --- | --- |
| 本机能解析配置并找到依赖 | `net-check` 返回 0 | 不连接 Relay，不检查业务 |
| 所需本地接口和地址存在 | `net-status` 返回 0 | 断线保留接口时也可能成立 |
| 会话已建立且仍在传输 | 检查两端最新的 `active via`、断线信息和 `VeilNet stats` | 旧的成功日志不能代表当前状态 |
| 实际业务可达 | 从两端检查路由，再访问已授权的测试服务 | ping 受 ICMP 策略影响。关键业务还要检查响应时间和完整性 |

`veil status <节点名> --json` 展示 `up` 的本地状态。VeilNet 跳过普通端口探测。即使得到 `listening`、`probe=skipped` 和退出码 0，Relay 仍可能离线。若此时 `net-status` 返回 4，先检查两端授权、配对和接口创建日志。

在相应角色的 bin 目录执行。Windows 使用同名 .exe，并将配置路径换成本机路径。

```sh
./veil net-check --config /etc/veilnet/client.json
./veil net-status --config /etc/veilnet/client.json
./veil-agent net-check --config /etc/veilnet/agent.json
./veil-agent net-status --config /etc/veilnet/agent.json
```

| 返回值 | 含义与处理 |
| --- | --- |
| 0 | 本地检查通过。再检查日志中的 active via 并从两端测试授权地址 |
| 2 | 参数、文件、占位符、配置或地址计划有误。按 stage 检查 arguments、file 或 configuration |
| 3 | 设备、辅助程序或系统查询失败。Linux 核对 /dev/net/tun 和 ip 的执行权限，Windows 核对 wintun.dll，数据报模式核对 veil-dgram 及其执行权限 |
| 4 | net-status 未找到全部匹配的接口及 IPv4。检查进程、配对与路由 |

两个命令只向标准输出写一行 JSON，支持将 `--config PATH` 放在命令前或后。参数错误时直接退出，不启动服务。Client 仅读取启用的组网节点，配置中可以同时有普通端口转发节点。至少需要一条组网配置。预检会检查环境变量或令牌文件解析后的示例占位符。

ready 反映本地依赖，interfaces[].active 在 net-check 中是 null，在 net-status 中反映本地网卡和地址。无法据此判断进程权限、驱动能否正常加载、当前授权或端到端可达性。保留网卡期间 active 也可能为真。

- Windows x64 可按 Mesh Linux 工作流的 windows 作业构建 .NET 10 自包含程序和 Go 辅助程序。将校验过的同架构 Wintun DLL 放在程序目录，以管理员身份测试。CI 验证真实网卡创建、UDP 注入与回收，以及两种角色发布后的配置检查。
- Linux x64 和 ARM64 使用[多站点指南](multisite.md)中的 systemd 单元。并行启动时保留 Client 的 reconnect，允许 Agent 稍后上线。CI 在独立网络命名空间用临时安装路径验证启动、地址、ping、停止与接口回收。
- OpenWrt 按[网关指南](gateways.md)安装。Client 服务执行 up，核对配置中所有启用的节点。两种架构的 CI 使用 OpenWrt 24.10.4 用户空间与 Ubuntu 内核，验证多对端配置预检、单链路传输和卸载。固件内核、procd 自启、设备性能与现场防火墙仍需单独验收。

## 从已授权的 Relay 发现站点

在可信管理机运行 Python 3.10+。每个来源使用对应 Relay 的 AdminToken 文件，POSIX 权限 0600，Windows 限制为管理员本人可读。只向已确认的管理端点发送令牌。远程使用证书有效的 HTTPS。仅回环 IP 允许 HTTP。不要公开管理面。

```sh
python3 -B deploy/multisite/discover.py \
  --source https://admin-a.example.com/admin/sites /secure/a.token \
  --source https://admin-b.example.com/admin/sites /secure/b.token --watch 15
```

支持 1–4 个来源，每轮输出一行 JSON。站点 ID 与 Relay 一样忽略大小写，显示时沿用第一个有效来源的写法。onlineVia 按命令行顺序从 1 编号，仅计入已启用且在线的站点。空数组表示当前可查询的目录均未报告在线。

unavailable 列出不可用来源。单个目录含重复 ID，或 enabled、online 缺失或不是布尔值时，整份目录不参与本轮合并，其他来源仍有效。无法据此推断该来源负责的站点均已下线。去掉 --watch 后查询一次，任一来源失败时返回 2。目录只展示 Relay 已知站点，不会据此下发凭据、建立信任或修改路由。

## 生成、轮换和撤销

在仓库根目录操作，把输出放到仓库外的受控目录。示例使用原生 TLS Relay。将 [topology.example.json](../deploy/multisite/topology.example.json) 复制为实际计划，替换 relays 和 stun。首轮保留空的 LAN 列表。两地场景可只保留 home、office 及 id 为 1 的链路。每条链路只需指定一次发起方向，建立后可双向通信。为每条链路固定唯一的 1–255 编号，预留 10.88.0.0/16。

```sh
umask 077
python3 -B deploy/multisite/manage.py /secure/plan.json /secure/v1
# 下一次维护时，仅轮换链路 1 的用户和端到端令牌，以及 office 注册令牌
python3 -B deploy/multisite/manage.py /secure/plan.json /secure/v2 \
  --previous /secure/v1 --rotate-link 1 --rotate-site office
```

1. 每次指定全新目录，检查命令成功和 controller.json 存在。此文件含所有密钥，只交给管理机，离线加密备份。不要分发整个目录。未指定 --previous 时所有令牌重新生成。已有手工配置不会自动导入。
2. 将 relay-acl.json 的 Users 和 Sites 与每台 Relay 上的现有授权合并，替换本计划管理的旧条目，保留无关配置和监听。每台网关只接收以自己站点命名的目录中的角色文件。检查所有配置的访问权限，分角色运行 net-check。
3. 在维护窗口内停止受影响连接，更新所有 Relay 及两端文件并重启对应服务。按链路验证授权、两端地址和业务，再逐步开放 LAN 前缀。轮换站点令牌会影响该 Agent 的全部注册。工具仅生成文件，未接管远程发布和重启。
4. 撤销时从计划删除链接，以最近一次生效的版本为 --previous 生成下一版。在所有 Relay 删除旧权限，终止相关会话，替换两端配置，停用 retired.json 列出的旧角色并移走过期文件。检查旧凭据不能再配对、路由消失、其他链路可用。单独生成新文件不能撤权。
5. 回滚时先停止故障版本。若涉及撤权或凭据泄漏，基于最新有效凭据重建原拓扑中仍允许的部分，避免恢复已撤销密钥。重新核对所有 Relay 授权和两端配置，必要时恢复原 WireGuard 路由。

使用 `--previous` 时，工具只需读取上一版的 controller.json。它会核对链路两端、站点凭据和角色文件清单，拒绝重复字段、重复配对及不一致的记录。若校验失败，请恢复最近一次生效的完整备份。省略 `--previous` 会轮换所有凭据。需要全部撤销时，可保留站点并将 `links` 设为空数组，后续以这次撤销的版本为起点。

## 切换与性能

先记录业务能容忍的最长无响应时间。分别测量从故障到路径恢复的时间、同一长连接两次成功响应之间的最大间隔，以及需要重建的连接数。业务超时早于路径恢复时，即使保留了接口，应用仍可能需要重连。三站点脚本在切换时暂停新一轮文件传输。请另用双 NAT 实验的 `SWITCH` 记录检查长连接。

**计划内切换。** 先确认备用中继已接受站点注册。停掉当前中继后，逐条核对两端日志、路由和真实业务响应。等每条新会话稳定运行至少 30 秒，再安排下一次切换。会话提前中断会触发逐次加长的重连等待，详见[双站点指南](veilnet.md)。排查时同时记录 `VeilNet reconnect in` 和 `active via`，避免把重连等待计入中继的配对耗时。紧急撤权按上文立即执行。

两端可在对应 veilNet 或 VeilNet 对象中设置 `"InterfaceHoldSeconds": 20`。默认 0，范围 0–30 秒。从旧会话释放接口时开始计时。重连仍需重新鉴权，只有相同本地配置、身份及协商路由能复用接口。期间保留路由但暂停转发，复用前清空排队数据。超时、设备故障、进程退出或配置撤换会释放设备。若要求断线立即撤路由，保留默认 0。启用自动回切需设置正数 probeIntervalSeconds 并允许重连和探测并发。

- Linux 双 NAT 实验在一条 TCP 连接上反复收发带序号的 4096 字节随机帧，两次阻断 UDP 再恢复。检查两端接口索引、每次回退与回切、返回数据和清理。SWITCH 记录最大回显间隔，包含应用的 100 毫秒发送间隔。TCP 重传可能引起明显停顿，超时短的应用仍可能断开，UDP 不补发。
- `SendQueueCapacity` 为每端本地发送队列上限，默认 128，范围 8–512。按需分配至多上限加一个读取缓冲区。不限速的可靠流保持入队顺序，队满时丢弃新包。QUIC 数据报或已设置发送速率的隧道按流轮转，同一流按入队次序发送。设置发送速率后，持续积压的小包每轮可连续发送至多 512 字节，大包每轮一个。这样在上下行带宽不同时，反向的短确认包可以更快发出。队满时，尚无排队包的流可从积压最多的流中替换一个未发包。每条流至少保留一个包，排队流数超过容量一半后停止替换。正在写入的包不会被替换。
- 上传时交互变慢，可在发送端的 VeilNet 对象中设置 `SendRateKbps`。按内层 IP 包长度计算发送速率，两个方向分别配置。默认 0，不限速。请先看[测速与设置方法](veilnet.md#发送速率)，并为外层传输留余量。
- 如果 Client 或 Agent 经 Relay 发送时偶尔停顿几毫秒，可仅在发送端的 VeilNet 配置中试用 `"EnableRelayBurstWait": true`。同一轮突发共享 16 毫秒等待时间。直连不受影响。持续拥塞时等待可能增加队满丢包或延迟，应在相同负载下比较开启前后的表现。移除此项或设为 `false` 后重新加载配置，即可恢复默认策略。
- 排查突发拥塞时，对比同一会话的 `queueWaits`、`queueResumed` 和 `queueFull` 增量。前两项记录进入等待和取得缓冲区的次数，最后一项记录队满丢弃的总包数。`flowReplaced` 是其中为新流让位的包数，已包含在 `queueFull` 内。还应检查虚拟网卡丢包、TCP 重传和延迟。队列过大可能延长排队时间。
- Mesh Linux 的 multisite 作业在同一 Ubuntu 主机的两个网络命名空间、同一 veth 网桥分别使用 QUIC direct DATAGRAM 与内核 WireGuard。检查路由和 MTU 1120，各方向各预热一次，交替下载同一 8 MiB 随机文件五轮，逐字节核对。BENCH 输出单连接 TCP 有效载荷速率中位数（十进制 Mbit/s）和空载 20 次 ping 的平均 RTT。对照接口仅用于实验，随后删除。结果受共享 CPU、虚拟化、TCP 及 HTTP 服务影响，无法预测公网、打洞成功率或设备上限。

在现场分别验证直连、允许的中继和回切。记录两端 CPU、队列丢包、RTT、业务超时和长连接存活情况，再决定是否逐段替换现有路径。
