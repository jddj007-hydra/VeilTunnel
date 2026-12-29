# VeilNet 延迟试验方法

[结果](README.md) · [逐组记录](observations.json) · [分轮指标](runs.csv) · [汇总](summary.csv) · [进程退出及队列](sessions.csv) · [重算脚本](verify.py)

## 比较对象

- `old` 使用 [69b3959](https://github.com/jddj007-hydra/VeilTunnel/commit/69b3959bb381134fd59015bd1125981980fbe739) 的留存包。本地用同一工具链从该提交重建，四个可执行文件摘要均与留存包吻合。
- `default`、`paced` 使用同一组工作树二进制。前者省略本地速率，后者在两端设置表中 `inner_kbps`。非对称组中 A、B 的数值分别见 `inner_kbps` 和 `inner_b_kbps`。程序按本端内层 IP 字节数限速，包括确认包和探测，外层封装、重传另占链路。除专门对比队列上限的组以外，两组均为默认 128 包队列。所有组均未开启短时等待。
- `relay128` 和 `relay512` 均使用 HTTP/3 中继，应用发送队列上限分别为 128 和 512 包。客户端在 A，Relay 和 Agent 均在 B。中继到 Agent 不经过模拟广域网。`dgram` 使用固定地址的 QUIC 直连数据报。`stream` 为固定地址 QUIC 可靠流直连。`wg` 使用内核 WireGuard，只有 `policy` 组对它另加内层限速。`raw` 直接走模拟链路。隧道 MTU 为 1120，外层为 1500。
- 同时升级四个程序是常规版本对照。混合版本试验单独标记，后缀 `-old` 前的组件仍在用旧版。实际程序与两个运行库的 SHA-256 逐次记录于 `setup.sha`。其中 `head` 表示共同起点，实际版本由摘要区分。

## 环境和时序

WSL2 Linux 6.6.87.2，x86-64。VeilNet 程序在隔离的 OpenWrt 用户空间运行，运行库为 .NET 10.0.16，编译使用 .NET SDK 10.0.201 和 Go 1.26.12。宿主提供 iproute2 6.1.0、iperf3 3.16 和 Python 3.12.3。两端各有独立网络命名空间，测试环境与外网无路由。测试配置、临时密钥和服务日志只保留在内存文件系统。该环境不包括家庭和办公室的公网路由、真实网关 CPU、无线干扰或打洞过程。

每轮重新建立隧道，核对活动路径、路由、MTU 与收发计数，双向独立传输随机数据并比对 SHA-256。文件核对先于链路整形，字节数与满载吞吐分别统计。再对两端外层出口用 netem 设置带宽、单向延迟和队长，对称组的两端参数相同。`1M`、`2M`、`4M`、`32M` 每端增加 5 ms，外层队列 128 包。`4-32M` 仅把 B 的上行改为 32 Mbit/s，A 仍为 4 Mbit/s。`64M` 每端增加 30 ms，外层队列 512 包以容纳在途数据。外层队列和应用的发送队列相互独立。`local` 不加模拟延迟或速率上限。

| 试验 | 业务负载 | 每次发送时长 | 探测开始 | 说明 |
| --- | --- | --- | --- | --- |
| `narrow` | 在 1、2、4 Mbit/s 链路上每向一条 TCP 连接 | 分别为 30、24、20 s | 6、5、4 s | 两向同时尽力发送，不依赖拥塞链路回传测试控制结果 |
| `asymmetric` | 4 与 32 Mbit/s，A 与 B 每向一条 TCP 满载 | 20 s | 4 s | `slow_only` 仅设置 A，`paced` 两端均设置。另测降低慢端预算和调整快端预算的组合 |
| `fixed` | 1 Mbit/s 链路每向业务目标 512 kbit/s | 20 s | 4 s | `even512` 每次 2 KiB，`burst512` 每次 64 KiB，最后一次补足总量 |
| `wan` | 每向均匀 16、突发 16、满载 | 11 s | 1.15 s | 两轮次序相反，`steady` 写 2 KiB，`half` 和 `max` 写 128 KiB |
| `direct`、`stream` | 单独复测固定地址 QUIC 数据报与可靠流 | 11 s | 1.15 s | 每向一条 TCP 满载，重新建连 |
| `afterburst` | 32 Mbit/s 直连数据报，同一会话依次跑均匀、突发、满载 | 每档 11 s | 1.15 s | 业务顺序固定。旧版、新版默认、新版 27,000 kbit/s 三种设置用 ABC、BCA、CAB 次序轮换 |
| `policy` | 1 Mbit/s 中继和 32 Mbit/s 数据报，各有相同速率的 WireGuard 对照 | 分别为 30、11 s | 6、1.15 s | 内层上限分别为 650 和 27,000 kbit/s。每种配置单独建连 4 次 |
| `interactive` | 单独建立一条双向 TCP 回显连接，1 和 32 Mbit/s 链路 | 分别为 30、11 s | 6、1.15 s | 同一条 TCP 连接先测空闲，再测满载。背景为两端各一条尽力发送的 TCP 连接 |
| `tune` | 32 Mbit/s，比较 26,000 和 27,000 kbit/s | 11 s | 1.15 s | 仅满载，WireGuard 在首尾各一次 |
| `match` | 32 Mbit/s，每向业务目标 24 Mbit/s 和不限速 | 11 s | 1.15 s | 另做四轮。均匀发送写 2 KiB，满载写 128 KiB，每轮反转负载次序 |
| `parallel` | 每向四条 TCP 同时满载 | 11 s | 1.15 s | iperf3 双向模式，汇报每向四条之和 |
| `backlog` | 每向四条 TCP，中继 512 和 128 包队列 | 11 s | 1.15 s | 每向 32 Mbit/s，外层队列固定 128 包。轮换四种程序和配置组合 |
| `peak`、`long` | 每向一条 TCP 同时满载 | 11 s | 1.15 s | 分别为不加整形和 60 ms 基础往返 |
| `compat` | 混合版本，双向满载 | 7 s | 0.65 s | 用于互通检查，单独列组 |

窄带、非对称和等量试验按单调时钟共同起跑。两端独立记录每秒累计收发，核对收到的字节模式，满载以 128 KiB 写入。计时结束时仅统计接收端已经读出的数据。负载后单独验证两向全 MTU 连通性。其余负载用 iperf3 的 `--bidir` 和接收端统计，满载不设应用速率上限。每个方向分别保留接收字节数、以秒为单位的时长和以 Mbit/s 为单位的实收速率。后两项各自保留三位小数。复核时检查二者的舍入区间是否与接收字节数相符。

1 Mbit/s 满载对照每轮包含四种条件，依次用完四种后才进入下一轮。以 A 表示旧版，B 表示新版 650 kbit/s，C 表示 WireGuard，D 表示新版默认。四轮依次为 ABDC、BCAD、CDBA、DACB，每种条件各在第一、第二、第三、第四位出现一次。`backlog` 沿用同一轮换次序，A 为旧版 512 包，B 为新版 512 包、24,000 kbit/s，C 为新版 128 包、24,000 kbit/s，D 为新版 512 包、不额外限速。其余成对的版本对照反转运行顺序。无整形第一批每版跑两次，第二批把新版放在首尾再跑两次。合并四次时各方向和各轮等权。非对称链路分三批，各有 4、3、9 种配置，每批均正序和倒序各一次。它们分别对应 `budgetcheck`、`reservecheck`、`asmcheck`。前两批用调整后的内层速率，最后一批包含旧版、新版默认和 WireGuard，对不同批次的差异还要考虑宿主负载。接近 WireGuard 吞吐的两档设置从早期调速试验选出。同一机器上分别运行 `match` 和 `tune`，对应使用预选速率的四轮验证与两轮对照。不同版本的流量试验串行执行，宿主仍有其他任务，未将单次差异当作稳定保证。

## 相同内层速率的复核

专设 `policy` 组，外层 netem 及内层隧道 MTU 与主试验相同。每个方向各有一条 TCP 连接尽力发送。对这组的每种带宽各安排四轮，顺序同 1 Mbit/s 主试验。A 为旧版加 Linux TBF，B 为新版使用自身调速，C 为 WireGuard 加 TBF 和 FQ-CoDel，D 为旧版加 TBF 和 FQ-CoDel。1 Mbit/s 跑中继，32 Mbit/s 跑数据报直连。两档分别和各自的 WireGuard 对照。汇总和原始数据里，`inner_kbps` 均指每端的内层速率上限。旧版和 WireGuard 的 `send_kbps` 为 0，限速由内核执行。

在隔离命名空间的两端，用 `tc` 给内层接口分别安装令牌桶。TBF 的 `burst` 取 8 ms 的额定字节数再加一个 MTU，即 1,770 和 28,120 字节。默认 FIFO 使用 143,360 字节的队列上限。FQ-CoDel 作为 TBF 的子队列，设为 128 包，其他参数保留默认值。新版只用程序内置调速，内层接口不添加 TBF。两个方向各自读回配置，保存在每轮的 `payload.inner`。测量时核对内层限速器有流量经过。Linux 的字节记账、计时粒度、TCP 分段和队列规则与程序不同，两者设定相同的名义预算，不保证实际发包节奏相同。

`tbf_tx` 为根队列字节数，`tbf_drop`、`tbf_over` 分别为其丢弃和超过速率限制的计数。超过速率限制的包仍有机会稍后发送。`fq_drop`、`fq_mark` 为 FQ-CoDel 的丢弃和拥塞标记。根队列和子队列的丢弃计数可能重叠。此组的 `fifo` 和 `codel` 都使用旧版程序，和选型组中名为 `fifo` 的程序按文件、试验组和二进制摘要区分。

## 持续交互测试

`interactive` 组把 UDP 回显换成短消息 TCP 回显，仍以每向 50 ms 的间隔各发 136 条消息。每次重新启动时先建立一条双向 TCP 连接，空闲探测与随后业务满载时的探测共用这条连接。两端同时发起请求，对端收到一条后立即原样回送正文并标记为回复。每条固定为 56 字节，含请求或回复标记、阶段和序号，按序读满一条才计时。两端都设置 `TCP_NODELAY`。排定下一条请求时不等待上一条回复，避免卡顿时自动减少探测数量。用单调时钟从生成请求开始计时，到读齐回复结束，包括本机套接字暂时无法写入的等待。每端独立使用非阻塞收发。若写入只能完成一部分，按原字节顺序继续。发送和回复最多各 136 条，暂存上限为 15,232 字节。`blocked_writes` 为写入暂时受阻的次数，`max_pending_bytes` 和 `pending_bytes` 分别为用户空间待写字节的峰值与截止值。1 Mbit/s 档最后留 14 秒收尾，32 Mbit/s 档留 1.2 秒。未回表示截止时还没读到完整消息，并不等同 TCP 丢包。

每档按正、反两轮做独立启动。先看未回次数，再看分位和 50 ms 内的回复占总发送数之比。应用实收仅统计两条背景 TCP 传输。首批使用阻塞写入的对照因一次超时而整体隔离，详情见[测量程序复查](choices.md#交互回显程序写入超时)。这个测试不使用 SSH 客户端，不包含显示刷新、终端处理或 SSH 协议开销。

## 读数与限制

1. 除持续交互测试外，在同一条隧道上双向发送 56 B UDP 回显请求。每 50 ms 各发一次，每端 136 次，混合版本检查每端 84 次。最后一包发出后，窄带三档分别留 14、10、8 秒收尾，非对称组留 8 秒，等量试验留 5 秒，其他档留 1.2 秒。空闲时每 40 ms 一次，每端 100 或 28 次。收到的报文校验序号和内容。计时使用单调时钟。分位数对该组两端所有已返回样本排序，取第 ⌈比例 × 数量⌉ 个。未回单列。丢失多的组可能低估实际等待。
2. 吞吐为接收端业务字节折算的十进制 Mbit/s。每向均值等权平均两个方向和各轮，分方向数值见 `ab_mbps` 与 `ba_mbps`。合并 P95 的比值不能解释为每轮都达到同一倍数。相邻交替只减少部分时段差异，同一轮内多个回显相关，不能当作独立实验次数。
3. `tcp_retrans` 是内层 TCP 重传计数，`wan_dropped` 来自外层 netem。`sessions.csv` 中的计数覆盖整个会话，从启动到退出，包括整形前的字节核对。应用 `queueFull` 已包含 `flowReplaced`。这些数值和 UDP 未回来自不同层面，不能相加。`app_cpu_ms_per_mib` 为负载阶段隧道进程及辅助程序累计 CPU 时间除以业务接收量。排除了负载程序和系统其他进程。内核 WireGuard 没有对应进程，留空。`host_busy` 是宿主全机忙碌比例。`helper_reads_per_mib` 根据两个辅助进程在 Linux `/proc` 中 `io` 的 `syscr` 增量计算，包含所有读调用。
4. 每次检查会话数、进程退出码、缓冲区上限和驱动收发。交付版对照实验对较慢的退出分阶段观察，单独列出达到 10 秒的中继。到 40 秒仍未退出则由脚本停止。两个端点的结果按约 10 秒的门槛验收。早期按 10 秒结束进程的两次失败和退出阶段的复查单列在[选型说明](choices.md)。

## 时间跳变复核

WSL2 中观察到系统日历时钟相对单调时钟偶尔向前跳数秒。UDP 计时与窄带发包共用单调时钟。每端额外记录了两种时钟的读数差，以检查结论对这些事件的敏感程度。[分方向与计时复核表](timecheck.csv) 中的三种算法如下。

1. 主结果使用全部收到的回显，`p95_ms` 和 `a_p95_ms`、`b_p95_ms` 分别为两端合并和各端发起的往返时间。
2. `consistent_p95_ms` 去掉同一回复用两种时钟计算的时长相差超过 10 ms 的样本。1 Mbit/s 旧版中继没有此类回复，设速版删去 2 条，剩下 905 与 1,086 条。P95 分别为 4,480.4 和 34.2 ms，按未舍入值相差 131.2 倍。这样筛选更容易去掉等待久的回复。
3. `no_step_p95_ms` 去掉任一端在整个探测阶段曾观察到超过 10 ms 日历时钟跳变的该次测量。上述两组仅剩 237 和 816 条，P95 为 3,893.3 和 33.9 ms，按未舍入值相差 114.9 倍。余下组别不再按轮次配对，样本不足时该列留空。

`match` 中直连和 WireGuard 的两档业务都没有回显跨越上述时钟差。用第三种口径筛选后，满载 P95 为 12.3 和 31.5 ms。所有筛选都只用于核对，未改动主表。

## 复核

在仓库根目录执行，重算不访问网络，也不会改写记录。同一脚本还核对[交互图](compare.html)内嵌的值与两份 CSV 逐项一致。第二条命令核对工作树，后续代码变动会使对应文件的摘要不再匹配。

```bash
"$HOME/.venvs/default/bin/python" docs/benchmarks/veilnet-low-latency-69b3959/verify.py
sha256sum --quiet -c docs/benchmarks/veilnet-low-latency-69b3959/source.sha256
```

本机另存两版安装包和复测脚本。两个中间版本相对交付版有差异的源文件保存在复测目录的 `controls/` 下，仅供核对。下列命令需要本机保留的 OpenWrt 根文件系统、程序包、用户命名空间与 TUN。请以普通用户运行。每次建立新的临时网络和结果目录，先核对摘要。参数依次选择版本、外层 Mbit/s、每端内层 kbit/s、路径、轮次和可选负载。`asymmetric` 用 A 的设置选择 A / B 的组合，支持 0 / 0、3,000 / 24,000、2,400 / 24,000、2,000 / 16,000、1,500 / 16,000 和 1,400 / 12,000 kbit/s。`expanded` 对应 2,000 / 21,000。`slow-only` 只设置 A 为 3,000，B 保持默认。`setup` 和 `runs.csv` 记录了每次实际参数和测量顺序。等额调速组的 `fifo`、`codel` 由脚本按链路速率选择 TBF 预算，`native` 必须显式传入相同预算。混合版本仅保留测量数据，本机脚本用于整套新旧版本的对照。

```bash
lab=artifacts/benchmarks/veilnet-low-latency-69b3959
bash "$lab/retest.sh" ref       1     0 relay128
bash "$lab/retest.sh" candidate 1   650 relay128
bash "$lab/retest.sh" candidate 1   650 relay128 1 fixed
bash "$lab/retest.sh" candidate  4  3000 relay128 1 slow-only
bash "$lab/retest.sh" candidate  4  3000 relay128 1 asymmetric
bash "$lab/retest.sh" candidate  4  2400 dgram    1 asymmetric
bash "$lab/retest.sh" candidate  4  2000 relay128 1 asymmetric
bash "$lab/retest.sh" candidate  4  2000 dgram    1 expanded
bash "$lab/retest.sh" candidate  4  1500 relay128 1 asymmetric
bash "$lab/retest.sh" candidate 32 24000 relay128 1 parallel
bash "$lab/retest.sh" candidate 32 24000 relay512 1 parallel
bash "$lab/retest.sh" ref      32     0 wg
bash "$lab/retest.sh" candidate 32 27000 dgram 1 match
bash "$lab/retest.sh" ref      32     0 wg    1 match
bash "$lab/retest.sh" ref       1     0 relay128 1 fifo
bash "$lab/retest.sh" ref       1     0 relay128 1 codel
bash "$lab/retest.sh" ref       1     0 wg       1 codel
bash "$lab/retest.sh" candidate 1   650 relay128 1 native
bash "$lab/retest.sh" ref      32     0 dgram    1 codel
bash "$lab/retest.sh" ref      32     0 wg       1 codel
bash "$lab/retest.sh" candidate 32 27000 dgram    1 native
bash "$lab/retest.sh" candidate 1   650 relay128 1 interactive
bash "$lab/retest.sh" ref      32     0 wg       1 interactive
bash "$lab/retest.sh" candidate 32 27000 dgram    1 interactive
```
