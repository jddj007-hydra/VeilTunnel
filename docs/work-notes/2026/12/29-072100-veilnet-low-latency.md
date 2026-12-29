# VeilNet 满载延迟与吞吐优化

2026-12-29 07:21 PST 创建 · 14:42 PST 更新 · 已完成本机验收，代码和测量结果已推送至 main

1. 项目位于 `/projects/VeilTunnel`。基于 main `69b3959` 的 20 个变更文件已提交至 [`74c74dc`](https://github.com/jddj007-hydra/VeilTunnel/commit/74c74dc5c0cbca092773075d9ec2d3ac785c4b02)，与[源文件摘要](../../../benchmarks/veilnet-low-latency-69b3959/source.sha256)一致。[`f7b134e`](https://github.com/jddj007-hydra/VeilTunnel/commit/f7b134e8461d33624217bb88ee34f7b57711d057) 保留了[上一次的对照结果](../../../benchmarks/69b3959/README.md)和原有 37 个测量及实机记录。随后修正了[复测方法](../../../benchmarks/69b3959/method.md)中指向本机文件的链接，测量数据未变。报告中的未提交状态截至 14:03 本机验收结束时。未在家庭或办公室切换服务。
2. 两端支持 [SendRateKbps](../../../veilnet.md#发送速率)，默认 0。端点合并已就绪的数据，按需轮转流量。开启调速时允许同一轮连续发出合计不超过 512 字节的小包。可靠流未设速时保持入队顺序。封装、路由协商和认证方式不变。按包调度、队满时替换、退出超时和首次 TCP 测量中断见[选型与失败记录](../../../benchmarks/veilnet-low-latency-69b3959/choices.md)。
3. [主报告](../../../benchmarks/veilnet-low-latency-69b3959/README.md)和[交互图](../../../benchmarks/veilnet-low-latency-69b3959/compare.html)包含 200 次独立启动的 226 组路径，110,456 条回显请求，1,151.5 MiB 独立文件校验。1 Mbit/s 双向满载的 H3 中继两端各设 650 kbit/s，UDP 回显 P95 为 4,480.4 → 34.2 ms，持续 TCP 短消息为 7,790.1 → 33.8 ms。32 Mbit/s 链路上，直连与 WireGuard 均按 27,000 kbit/s 调速后，P95 为 12.2 和 17.0 ms。高速、空闲和不调速条件不能套用百倍结果。
4. [本地验收](../../../benchmarks/veilnet-low-latency-69b3959/validation.md)通过 .NET 190 项、Go 测试及竞态检查、Python 13 项、100 轮队列压力测试、安装包、双 NAT、H2 和三站点切换。首次双 NAT 发现工具位置不符合程序受信路径，仅在私有命名空间中补齐 `wg`，完整重跑通过。三站点持续 1,800.5 秒，共 1,621 轮、14 次运行中切换。另测 512 包、24,000 kbit/s，原 TCP 连接保持在线，最大回显间隔 13.423 秒。未测 systemd、ARM 或 Windows 原生运行。
5. Linux musl x64 网关包与 Relay 保存在 `artifacts/gateways/veilnet-low-latency-69b3959/`。本机隔离复测工具和 13 次包复测记录保存在 `artifacts/benchmarks/veilnet-low-latency-69b3959/`。两处沿用已有 Git 忽略规则。安装包和工作树使用同一份[源文件摘要](../../../benchmarks/veilnet-low-latency-69b3959/source.sha256)。[复测方法](../../../benchmarks/veilnet-low-latency-69b3959/method.md#复核)包含指标口径和命令。

可在项目根目录复核本地结果和源码。

```bash
bench=docs/benchmarks/veilnet-low-latency-69b3959
"$HOME/.venvs/default/bin/python" "$bench/verify.py"
sha256sum --quiet -c "$bench/source.sha256"
(cd artifacts/gateways/veilnet-low-latency-69b3959 && sha256sum --quiet -c SHA256SUMS)
```

> 在 /projects/VeilTunnel 继续复核 VeilNet 提交 74c74dc。先看 docs/work-notes/2026/12/29-072100-veilnet-low-latency.md 和 docs/benchmarks/veilnet-low-latency-69b3959/README.md，核对工作树及源码摘要。需要继续实机测试时，按授权范围保持原家办路由不变，分方向测上行与满载回显。
