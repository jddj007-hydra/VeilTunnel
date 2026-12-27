# VeilNet 网关部署与回滚

家庭放 Client，公司放 Agent。两端和 Relay 使用同一版代码。包内自带 .NET 10 运行时和同架构的 veil-dgram，双站点 IPv4 组网不依赖 WireGuard。示例用原生 TLS 连接 Relay，直连成功后走 QUIC DATAGRAM。无需 WSS。请保留独立的管理通道和原有 WG 配置，先用不重叠的测试地址验证。

## 选择安装包

运行 `uname -m`，再核对系统的 C 库。PR 的 VeilNet gateways 工作流提供 veilnet-arm64 和 veilnet-x64 两个临时制品，保留 7 天。解开对应 ZIP 后只取本机所需角色和 RID 的 tar.gz 与同名 .sha256 文件。

| 系统 | aarch64 | x86_64 |
| --- | --- | --- |
| 常规 Linux（glibc） | linux-arm64 | linux-x64 |
| OpenWrt（musl） | linux-musl-arm64 | linux-musl-x64 |

没有 32 位 ARM 或 MIPS 包。也可在装有 .NET 10 SDK、Go 1.26、Bash、binutils、GNU coreutils 和 GNU tar 的 Linux 构建机上从仓库根目录构建。输出在 `artifacts/gateways`。脚本会核对 ELF 架构和 musl 解释器。包内文件和目录统一标记为 UID/GID 0:0，去掉组和其他用户的写权限。普通用户解压后文件归该用户所有，安装时仍需核对管理员归属和权限。

```sh
bash scripts/publish-gateway.sh linux-musl-arm64
```

从可信构建获取制品。校验和用于发现损坏，不能证明来源。以 OpenWrt ARM64 家庭端为例，在只有管理员可写、空间充足的目录逐步执行，校验失败即停止。

```sh
name=veilnet-client-linux-musl-arm64
sha256sum -c "$name.tar.gz.sha256" &&
  tar -xzf "$name.tar.gz" &&
  cd "$name" &&
  sha256sum -c SHA256SUMS
```

包内的 `gateways.md` 是部署入口。操作指南和 `topology.example.json` 可离线阅读。测试代码、工作流和实验脚本的链接指向源代码仓库。在没有 Git 提交信息的源码归档中打包时，这些链接回到 `main`。文中的 `scripts/`、`deploy/` 命令需要对应版本的完整仓库。

## 两端配置

1. 按 [Relay 传输配置](relay-transports.md) 开启 Native.Tls 并配置可信证书。将 [双站点示例](veilnet.md) 的用户和站点合并到现有 VeilRelay 中。仓库另有 `samples/veilnet.relay.example.json`。保留原有账号、监听和授权。Relay 用户、站点及 Agent 都要显式允许同一个 `net://office`。
2. 从各自包内的 client.example.json 或 agent.example.json 复制配置。包内示例使用 Client 节点名 `gateway` 和站点名 `office`。OpenWrt 服务也支持[多站点配置](operations.md)，Client 以 up 启动全部启用节点。替换 relay.example.com 和 192.0.2.10:3478，使用两端可达的 TLS Relay 和可信 IPv4 STUN 服务。
3. 分别生成独立的高强度随机用户、站点和端到端令牌。用户令牌仅给 Client 和 Relay，站点令牌仅给 Agent 和 Relay，端到端令牌只给 Client 和 Agent。限制文件权限，不把真实配置提交到仓库。
4. 首次将双方本地和远端子网数组都改为 `[]`，保留互为镜像的 10.88.0.1 和 10.88.0.2，MTU 均为 1120。先启动 Agent，再启动 Client。

## 常规 Linux

需要可用的 /dev/net/tun、iproute2、网络管理权限以及系统 OpenSSL、CA 根证书、ICU 和 C++ 运行库。程序目录和配置都应由管理员控制。分别在两个解压目录中以管理员身份执行相应段落，已有配置直接编辑。服务化时使用绝对路径。

```sh
# 公司
umask 077
test -e agent.json || cp agent.example.json agent.json
chmod 600 agent.json
vi agent.json
./bin/veil-agent --config "$PWD/agent.json"
```

```sh
# 家庭
umask 077
test -e client.json || cp client.example.json client.json
chmod 600 client.json
vi client.json
./bin/veil --config "$PWD/client.json" gateway
```

## OpenWrt 24.10.4

先检查空间和内存。每个角色压缩后约 30 MiB，解压约 40 MiB，安装时还要为 /opt 下的副本和依赖留空间。/tmp 通常占用内存。一次 ARM64 实验中 Client 进程驻留约 84 MiB，未计辅助进程、内核缓冲和其他服务，也不是峰值上限。小闪存或低内存设备优先考虑独立 Linux 旁路网关。

```sh
df -h /overlay /tmp
free
opkg update
opkg install kmod-tun libstdcpp6 libopenssl3 zlib ip-full ca-bundle jsonfilter
ls -l /dev/net/tun
ip -V
```

使用与固件内核匹配的软件源。确认 ip-full 可用，依赖或内核模块不匹配时停止安装。以 root 在对应角色解压目录运行以下命令。公司端将第一行改为 `role=agent`。安装脚本拒绝覆盖已有程序或服务，不会自动启动、启用服务或更改防火墙。

```sh
role=client
sh ./install.sh
umask 077
cfg=/etc/veilnet/$role.json
test -e "$cfg" || cp "$role.example.json" "$cfg"
chmod 600 "$cfg"
vi "$cfg"
service=/etc/init.d/veilnet-$role
"$service" check && "$service" start
logread -e veil
```

check 会检查 TUN、文件归属和权限、示例占位符、必要字段和运行时启动。连接、令牌授权和地址计划仍需实际握手验证。在实机上验证 stop、start、断线恢复和管理链路后，按需执行 `"$service" enable`，重启设备复查服务和路由。升级固件前单独安全备份配置，不依赖 sysupgrade 保留手动安装的程序。

## 验收和撤回

- 在家 ping 10.88.0.2，在公司 ping 10.88.0.1。检查 `ip address show veil0` 和 `ip route show dev veil0`。日志中的 QUIC punched DATAGRAM 表示 UDP 打洞成功，via relay 表示业务流量仍经过中继。中继期间回切需要可用的并发名额和两次连续成功探测。切换可能中断原有 TCP 会话。
- 再按 [路由和防火墙](veilnet.md#路由和防火墙) 逐个加入不与现有线路重叠的测试网段。核对两侧回程路由、IPv4 转发和防火墙，按源、目的、端口最小授权。程序仅为新接口设置对端和业务路由，不会自动修改默认路由、NAT 或防火墙。用两侧 LAN 主机分别发起连接并校验文件，复查 WG 管理链路。
- Linux 前台进程可用 Ctrl+C 退出。OpenWrt 按下列步骤撤回对应角色。卸载保留 /etc/veilnet 下的配置。检查接口和业务路由消失，撤回手动添加的路由和防火墙规则。回退版本时从可信旧包重新安装，核对配置兼容性再启动。

```sh
role=client
/etc/init.d/veilnet-$role stop
/etc/init.d/veilnet-$role disable
sh /opt/veilnet-$role/remove.sh
```

## 自动验证范围

CI 在原生 ARM64 和 x64 Ubuntu 24.04 上运行两端 glibc 包，也在经 SHA-256 校验的 OpenWrt 24.10.4 armsr/armv8 和 x86/64 根文件系统内运行 musl 包。两个网络命名空间使用宿主内核和真实 TUN，固定地址直连，测试双向 1120 字节 ICMP、4 MiB 文件比对、退出清理，以及 OpenWrt 安装、拒绝重复安装、配置检查和离线卸载。双 NAT 打洞及中继回退由独立 Linux 实验覆盖。

OpenWrt 实验使用 chroot，执行 init 脚本的 check 后直接运行程序。路由器内核、procd 开机与崩溃重启、实际防火墙、闪存写入、长时间负载和公网吞吐仍需在目标设备验证。
