# Veil

> [VeilNet 运维与切换验证](docs/operations.md)（实验性）涵盖跨平台预检、多 Relay 站点发现、集中配置和密钥轮换、网卡保留与 WireGuard 对照测试。

> [VeilNet 多站点组网、动态路由与多中继容灾](docs/multisite.md)（实验性）提供三站点配置生成器、Linux systemd 模板和长稳测试。

> [VeilNet 双站点虚拟组网](docs/veilnet.md)（实验性）可使用 Linux TUN 或 Windows Wintun 双向转发 IPv4，支持 QUIC DATAGRAM 直连与中继回退。两端均无需安装 WireGuard。另见 [Linux ARM64、x64 和 OpenWrt 部署指南](docs/gateways.md)。

> [形态 D 可选 QUIC 直连](docs/quic-direct.md)支持独立 UDP 打洞，无需 WireGuard 或预设对端公网地址。由 [Relay](docs/relay-transports.md) 负责配对、授权与回退。两端可分别选用 WSS、WS、原生 TLS、TCP 或 QUIC。仅两端显式配置时尝试直连。

> 实验功能：[Linux WireGuard 直连与中继回退](docs/mesh.md)。默认关闭，保留原有 A–D 模式。

轻量级 .NET WebSocket ↔ TCP 隧道。

- **Server（NuGet：`Veil.Server`）**：可嵌入 ASP.NET Core 的 Middleware / Endpoint（正向隧道 + 反向中继）  
- **Relay / Agent（形态 D 反向中继）**：公网 `veil-relay` + 客户内网无公网 IP 独立服务 `veil-agent`，支持多站点多用户分权、热重载即时吊销、端到端加密  
- **Client**：独立控制台 `veil`，支持直连与反向中继、多节点 `up` 与一键 `veil rdp` 启动 Windows `mstsc`  
- **四种产品形态 A / B / C / D**：按目标主机有无公网 IP 与运维需要选

设计参考 [Chisel](https://github.com/jpillora/chisel) 与 [WSTunnel](https://github.com/erebe/wstunnel)，协议与路径刻意保持普通 API 外观。

> 仅用于你拥有或已获授权的主机。默认白名单只允许回环地址上的目标端口。

---

## 四种产品形态（A / B / C / D）

四种都是一等公民，按场景选，不强制最重的形态。

| 形态 | 是什么 | 目标机需公网 IP | 样例 / 交付物 | 重启业务服务端 | 复杂度 |
|------|--------|-----------------|---------------|----------------|--------|
| **A. 嵌入 Embed** | Veil 进业务 WebAPI 同进程 | 需要 | `Veil.Server` NuGet + `Veil.Demo` | **断隧道** | 最低 |
| **B. 侧车 Sidecar** | 独立小进程只跑 Veil，**另端口**；网站仍走原 nginx | 需要 | `Veil.Sidecar` | 不断 | 中 |
| **C. Edge 在前** | Edge 做对外入口：隧道 + 反代到 nginx/API | 需要 | `Veil.Edge` + `Veil.Backend` | 不断 | 高 |
| **D. 反向中继 Relay** | 客户内网 `Veil.Agent` 主动出站连公网 `Veil.Relay` | **不需要**（能出站 443 即可） | `Veil.Relay` + `Veil.Agent` + `veil rdp` | **不断**（独立系统服务） | 中高 |

**怎么选：**

- 只是试玩 / 能接受掉线再连 → **A**  
- 目标机有公网 IP、发版不断 SSH、不想动整站入口 → **B**（运维口独立端口，防火墙收紧）  
- 目标机有公网 IP、要单一域名入口 → **C**  
- **目标机在客户内网/NAT 后无公网 IP**、要远程桌面 `3389` / `22` 且分权赋能客户与运维 → **D**（完整指南见 [`docs/reverse-relay.md`](docs/reverse-relay.md)）

**原则：** 隧道进程的生命周期，必须长于你要用它去重启的那个进程。  
A 的生命线 = WebAPI；B/C 的生命线 = 侧车 / Edge；D 的生命线 = 客户机独立 `VeilAgent` 系统服务。

```
A:  Client ──WS──► WebAPI(+Veil) ──TCP──► sshd
B:  Client ──WS──► Veil.Sidecar:port ──TCP──► sshd
    Browser ─────► nginx ──► WebAPI          （互不干扰）
C:  Client ──WS──► Edge ──TCP──► sshd
    Browser ─────► Edge ──► nginx ──► WebAPI
D（WSS 示例）:  Client/mstsc ──WSS──► Veil.Relay(:443) ◄──WSS出站── Veil.Agent(独立服务) ──TCP──► 127.0.0.1:3389 / 22
```

---

## 项目结构

```
VeilTunnel/
├── Veil.sln
├── README.md
├── LICENSE
├── docs/
│   ├── reverse-relay.md               # 形态 D：反向中继完整架构、分权与部署指南
│   ├── veilnet.md                     # 双站点 IPv4 组网
│   ├── multisite.md                   # 多站点路由、容灾与压测
│   ├── operations.md                  # 预检、站点发现、凭据轮换与回滚
│   └── multi-node-cli.md
├── deploy/
│   ├── multisite/                     # 离线配置生成、发现工具和 systemd 单元
│   └── openwrt/                       # 网关安装、预检和 procd 服务
├── scripts/
│   ├── pack.sh                        # 打包 Veil.Server.nupkg
│   ├── publish-gateway.sh             # Linux 与 OpenWrt 网关打包
│   ├── publish-reverse-relay.sh       # 一键发布 Relay / Agent / Client 交付包
│   └── launch-rdp.cmd                 # Windows 客户双击一键启动隧道 + mstsc
├── tools/veil-dgram/                  # 可选的 Go QUIC DATAGRAM 辅助程序
├── src/
│   ├── Veil.Server/                   # NuGet 库（A/B/C 正向 + D 反向中继中间件）
│   ├── Veil.Relay/                    # D：公网中转服务端（支持热重载分权与 /admin/sites）
│   ├── Veil.Agent/                    # D：客户内网独立反向代理（Windows 服务 / systemd）
│   └── Veil.Client/                   # 控制台 veil（支持 A/B/C/D、veil up、veil rdp）
├── tests/
│   └── Veil.Tests/                    # 单元 + 端到端集成测试（正向与反向中继全覆盖）
└── samples/
    ├── Veil.Demo/                     # A：嵌入 quickstart
    ├── Veil.Sidecar/                  # B：独立隧道宿主（无反代）
    ├── Veil.Edge/                     # C：长寿入口 + 反代
    ├── Veil.Backend/                  # C：可重启业务样例
    └── veil.relay.client.config.example.json
```

---

## 协议（简要）

WebSocket 建立后：

1. **应用层 E2E 握手（明文，仅公钥）**  
   - C→S：`[0x10][u16be spkiLen][P-256 SPKI]`  
   - S→C：`[0x11][u16be spkiLen][P-256 SPKI][16 salt]`  
   - 用 ECDH + HKDF-SHA256 派生双向 AES-256-GCM 密钥；**Token 混入 IKM**（没有 Token 解不开后续帧）
2. **之后所有业务帧均为密封帧**  
   `[12 nonce][ciphertext || 16-byte tag]`  
   明文依次为：open 控制帧 → status → TCP 双向载荷  
   - open：`[0x01][u16be jsonLen][{"t":"127.0.0.1:22"}]`  
   - status：`[0x02][u8 status][u16be msgLen][msg]`

因此即便走明文 `ws://:80`，或 WAF 持有站点证书做了 TLS 卸载，中间人也**看不到**目标地址和 TCP/SSH 内容，只能看到不透明二进制。

**认证只走 E2E：** Token 仅参与会话密钥派生（混入 HKDF IKM），**永远不出现在** HTTP Header / Query / Bearer。  
升级请求看起来像普通浏览器 WebSocket；WAF / 反代 access log 里没有密钥。  
错误 Token ⇒ 密封 open 帧 GCM 解不开 ⇒ 会话直接关闭。

---

## 形态 A：嵌入 WebAPI（NuGet）

同进程最简单。适合本地、或「断线可接受」的维护。

### 安装

**NuGet（推荐）：**

```bash
# 从 nuget.org（发布后）
dotnet add package Veil.Server

# 或本地打包
./scripts/pack.sh
dotnet nuget add source "$(pwd)/artifacts/nuget" --name veil-local
dotnet add package Veil.Server --source veil-local
```

**项目引用 / 源码：**

```bash
dotnet add YourWebApi.csproj reference path/to/Veil.Server/Veil.Server.csproj
```

### `Program.cs`

```csharp
using Veil.Server;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddVeil(builder.Configuration);
// 或：
// builder.Services.AddVeil(o =>
// {
//     o.Path = "/api/v1/stream";
//     o.Token = builder.Configuration["Veil:Token"]!; // 仅 E2E KDF
//     o.AllowedTargets = ["127.0.0.1:22", "127.0.0.1:3306"];
// });

var app = builder.Build();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

app.UseVeil();            // Middleware，路径 = Veil:Path
// app.MapVeil();         // 或 Minimal API
// app.MapVeil("/internal/sync");

app.MapControllers();
app.Run();
```

### `appsettings.json`

```json
{
  "Veil": {
    "Path": "/api/v1/stream",
    "Token": "use-a-long-random-secret",
    "AllowedTargets": [
      "127.0.0.1:22",
      "localhost:22",
      "[::1]:22"
    ],
    "ConnectTimeout": "00:00:10",
    "IdleTimeout": "00:30:00",
    "BufferSize": 16384,
    "MaxSessions": 64
  }
}
```

```bash
export Veil__Token="$(openssl rand -hex 32)"
```

### 配置项

| 选项 | 说明 | 默认 |
|------|------|------|
| `Path` | WebSocket 路径 | `/api/v1/stream` |
| `Token` | 共享密钥，**仅**混入 E2E KDF（不进 HTTP） | `""` |
| `AllowedTargets` | 本机 `host:port` 白名单 | loopback:22 |
| `ConnectTimeout` | 连本机 TCP 超时 | 10s |
| `IdleTimeout` | 双向空闲超时，`00:00:00` = 不限制 | 30m |
| `BufferSize` | 单方向缓冲区 | 16384 |
| `MaxSessions` | 最大并发，`0` = 不限制 | 64 |

### 代价

`systemctl restart webapi` = **当前隧道与 SSH 全部断开**。  
经隧道发版时：改完退出 → 外面发版 → client 重连再 ssh；或改用 **B / C**。

样例：`samples/Veil.Demo`。

---

## 形态 B：侧车独立端口

隧道跑在**另一个常驻进程**（`Veil.Sidecar`），业务 WebAPI 随便重启；网站继续走原来的 nginx，**不必**把整站接到 Edge 后。

```
veil client ──► :18090 Veil.Sidecar ──► 127.0.0.1:22
浏览器     ──► :80    nginx         ──► WebAPI
```

### 何时选 B

- 要「发版不断 SSH」  
- 接受运维口是**独立端口**（防火墙 / 安全组只放行自己）  
- 不想维护 YARP、Host、`server_name`、整站反代  

### 本地

```bash
# 默认 http://127.0.0.1:18090
dotnet run --project samples/Veil.Sidecar

curl -s http://127.0.0.1:18090/health
# {"status":"healthy"}
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18090/api/v1/stream
# 400（非 WebSocket）

export VEIL_TOKEN=dev-change-me
dotnet run --project src/Veil.Client -- client \
  -s ws://127.0.0.1:18090/api/v1/stream \
  -t "$VEIL_TOKEN" -l 2222 -r 127.0.0.1:22
```

配置与形态 A 相同（`Veil:*`）。Sidecar **没有** `Edge:*`，也不反代任何 HTTP。

### 部署

```bash
dotnet publish samples/Veil.Sidecar/Veil.Sidecar.csproj -c Release -o /opt/veil/sidecar
sudo cp samples/Veil.Sidecar/deploy/veil-sidecar.service /etc/systemd/system/
# 改单元里的 Veil__Token，防火墙只放行自己的管理 IP → :18090
sudo systemctl enable --now veil-sidecar
```

客户端：

```bash
veil client -s ws://server:18090/api/v1/stream -t "$VEIL_TOKEN" -l 2222 -r 127.0.0.1:22
```

日常只 `systemctl restart webapi`（以及 nginx）；少动 `veil-sidecar`。

### 注意

- 侧车进程是生命线，少重启。  
- **不要**再把侧车挂到会 `restart` 的公网 nginx 后面还当唯一通道；B 的价值就是隧道**旁路**网站入口。  
- 端口务必防火墙收紧；Token 与白名单照旧。  
- 样例：`samples/Veil.Sidecar`。

---

## 形态 C：Edge 在前

对外统一入口：隧道在 Edge 终结（不经 nginx），其它 HTTP 反代到本机 nginx 或 Backend。

### 何时选 C

- 要**同一域名 / 证书**进站  
- nginx 与 WebAPI 都要能 restart，隧道还在  
- 能接受 Host 转发、`UpstreamUrl`、真 IP 透传等配置  

### 生产架构

```
Client / veil CLI
        │  :443（TLS 在 Edge 或云 LB）
        ▼
┌────────────────────────────────────┐
│  Veil.Edge（长寿）                  │
│  UseVeil → 本机 TCP（如 :22）       │  ← 隧道不经 nginx
│  其它 HTTP → YARP → 本机 nginx     │
└────────────────┬───────────────────┘
                 ▼
┌────────────────────────────────────┐
│  Nginx（仅 127.0.0.1，可 restart）   │
│  /     → 前端静态                   │
│  /api/ → WebAPI                    │
│  透传 XFF（勿用 $remote_addr 覆盖）  │
└────────────────┬───────────────────┘
                 ▼
           WebAPI（可 restart）
```

要点：

1. **Veil:Path** 由 Edge 本地处理，不要再给 nginx 写隧道专用 location。  
2. 内网 nginx 的 `/` 与 `/api/` 分流照旧。  
3. 生命线只有 Edge；日常只 `restart` Backend / nginx。

### 本地双进程演示（无 nginx）

```bash
# 终端 A — 可重启的业务 API
dotnet run --project samples/Veil.Backend --urls http://127.0.0.1:5081

# 终端 B — 入口 + 隧道（UpstreamUrl 默认指向 5081）
dotnet run --project samples/Veil.Edge --urls http://127.0.0.1:5080

curl -s http://127.0.0.1:5080/api/v1/hello
curl -s http://127.0.0.1:5080/whoami \
  -H 'X-Forwarded-For: 203.0.113.10' \
  -H 'X-Real-IP: 203.0.113.10'
# 期望 remoteIp == 203.0.113.10

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5080/api/v1/stream  # 400

export VEIL_TOKEN=dev-change-me
dotnet run --project src/Veil.Client -- client \
  -s ws://127.0.0.1:5080/api/v1/stream \
  -t "$VEIL_TOKEN" -l 2222 -r 127.0.0.1:22
```

手测：只停 Backend → Edge 上 WS 仍在；HTTP 会短暂 502。

### 真实客户端 IP（WebAPI）

Edge **SET** `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Proto` 为已解析客户端 IP。  
下游 `ForwardLimit = 1` + 信任 loopback。

经内网 nginx 时**必须透传**（见 `samples/Veil.Edge/deploy/nginx.example.conf`）：

```nginx
proxy_set_header X-Real-IP         $http_x_real_ip;
proxy_set_header X-Forwarded-For   $http_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
# 错误：X-Real-IP $remote_addr  → WebAPI 全是 127.0.0.1
```

### Edge 配置

| 选项 | 说明 | 本地默认 |
|------|------|----------|
| `Veil:*` | 与 A 相同 | 同 Demo |
| `Edge:UpstreamUrl` | 非隧道上游 | `http://127.0.0.1:5081/` |
| `Edge:PathRemovePrefix` | 去前缀，空=透传 | `""` |
| `Edge:UpstreamHost` | 强制上游 Host（`server_name`）；空=客户端 Host | `""` |
| `Edge:StripHostPort` | 去掉客户端 Host 的 `:端口` | `true` |

```bash
export Veil__Token="$(openssl rand -hex 32)"
export Edge__UpstreamUrl="http://127.0.0.1:80/"
# export Edge__UpstreamHost="app.example.com"
```

nginx **不同 listen 端口**的站点不能单靠 Host 区分，需不同 `UpstreamUrl`（如 `:80` vs `:8088`）。

### systemd / TLS

- 单元示例：`samples/Veil.Edge/deploy/veil-edge.service`、`veil-backend.service`  
- 日常：`systemctl restart veil-backend`；少动 `veil-edge`  
- TLS：云 LB 终结，或 Kestrel 证书；内网 nginx 只绑 loopback  

样例：`samples/Veil.Edge`、`samples/Veil.Backend`。

---

## 打包 NuGet（Veil.Server）

```bash
./scripts/pack.sh
# 或指定版本
VERSION=1.0.1 ./scripts/pack.sh

# 输出
ls artifacts/nuget/Veil.Server.*.nupkg
```

推到 nuget.org（需 API Key）：

```bash
dotnet nuget push artifacts/nuget/Veil.Server.*.nupkg --source https://api.nuget.org/v3/index.json --api-key "$NUGET_API_KEY"
```

库本身**零额外 PackageReference**，仅 `FrameworkReference` → `Microsoft.AspNetCore.App`。  
Client / Edge 样例不打进此包。

---

## 客户端

### 构建

```bash
dotnet build src/Veil.Client/Veil.Client.csproj -c Release
# 输出: src/Veil.Client/bin/Release/net8.0/veil
```

发布单文件（可选）：

```bash
dotnet publish src/Veil.Client/Veil.Client.csproj -c Release -r linux-x64 --self-contained false /p:PublishSingleFile=true -o ./dist
```

### 配置文件（推荐）

同一份 `veil` 二进制也可叫 `veil_c`（复制或符号链接）。配好多节点后：

```bash
veil_c up         # 一个进程里同时启动所有 enabled 节点（前台）
veil_c up -d      # 同上，后台运行
veil_c down       # 停掉后台的 up
veil_c status     # 每个节点的状态（--json 给脚本用）
veil_c list       # 列出节点
veil_c init       # 写出示例配置

veil_c            # 只启动 default 节点（前台）
veil_c office     # 只启动名为 office 的节点
veil_c up home office   # 只启动这几个（忽略 enabled）
```

`up` 起来后会对每个节点做一次握手探测（连服务器 → E2E 握手 → Open），Token 错、服务器不通、远端不可达都会立刻打在日志和 `status` 里，而不是等到第一次 `ssh` 才发现。一个节点端口被占或 Token 文件缺失只影响它自己。`--no-probe` 可跳过探测。

配置查找顺序：`--config` / `-c` → 环境变量 `VEIL_CONFIG` → 当前目录 `veil.json` → `~/.config/veil/config.json`（Windows：`%APPDATA%\veil\config.json`）。

```json
{
  "default": "home",
  "defaults": {
    "remote": "127.0.0.1:22",
    "reconnect": true
  },
  "nodes": {
    "home": {
      "server": "wss://home.example.com/api/v1/stream",
      "token": "${VEIL_TOKEN_HOME}",
      "local": 2222
    },
    "office": {
      "server": "wss://office.example.com/api/v1/stream",
      "tokenFile": "~/.config/veil/office.token",
      "local": 2223,
      "enabled": false
    }
  }
}
```

- `default`：`veil_c` 不带名字时用的节点
- `defaults`：所有节点的缺省值，节点字段覆盖它
- `enabled`：默认 `true`；`false` 的节点 `veil_c up` 会跳过，但仍可按名字单独启动。也可写在 `defaults` 里统一关掉，再逐个节点 `"enabled": true` 打开
- `token` 支持 `${ENV}` / `$ENV`；也可用 `tokenFile` 指向只含密钥的文件（启动时才读取）
- `local` 可以是数字端口或 `host:port`；多节点同时 `up` 时端口不能重复
- 单节点命令的命令行参数覆盖配置（例如 `veil_c -l 3333`）。`up` 只接受对所有节点同样生效的参数（`-k`、`--connect-timeout`、`--reconnect-delay`、`--no-reconnect`、`--buffer`），`--server` / `--token` / `--local` / `--remote` 是单节点参数，`up` 会拒绝
- 完整示例：`samples/veil.client.config.example.json`

`veil start [name]` 与 `veil_c [name]` 相同。

### 后台服务

要常驻、关终端也不掉，用服务或守护进程。推荐把 `up` 装成服务，一条服务管所有节点。

```bash
# Linux：systemd 用户服务（推荐）
veil_c service install up         # 所有 enabled 节点 → veil-up.service
veil_c service status up
veil_c service logs up
veil_c service stop up
veil_c service uninstall up

veil_c service install            # 只跑默认节点 → veil.service
veil_c service install office     # 只跑指定节点 → veil@office.service

# 不经过 systemd：直接脱离终端
veil_c up -d
veil_c status
veil_c down
```

- 单元文件写在 `~/.config/systemd/user/`，`Restart=always`；只写当前安装的那个单元，`uninstall` 会把它删掉。只有单元处于 enabled / active 时 `up -d` / `down` / `service *` 才转交 systemd，否则走 PID 文件
- `veil service install --linger` 会 `loginctl enable-linger`，没登录也会拉起
- 守护进程日志 / PID / 状态：`~/.local/state/veil/`（Windows：`%LOCALAPPDATA%\veil\`）；日志超过 5 MB 时轮转一份 `.1`
- Windows 的 `service install up` 会建一个登录时启动的计划任务 `Veil-up`
- 后台进程的工作目录是家目录，配置路径会在启动时固定为绝对路径

`veil_c status` 输出示例：

```text
Config: /home/me/.config/veil/config.json
Up:     pid=4321 since 2026-09-07 09:00:12

  * home    listening  127.0.0.1:2222 → 127.0.0.1:22  probe ok
    office  listening  127.0.0.1:2223 → 127.0.0.1:22  probe failed: server rejected session (check token)
    lab     failed     2224           → 127.0.0.1:22  local port in use (2224)
    old     stopped    2225           → 127.0.0.1:22 (disabled)
```

`status <name>` 的退出码：0 运行中，3 未运行，2 节点不存在。

### 用法

```text
veil client \
  --server wss://example.com/api/v1/stream \
  --token  "$VEIL_TOKEN" \
  --local  2222 \
  --remote 127.0.0.1:22
```

| 参数 | 说明 |
|------|------|
| `--config, -c` | 指定配置文件 |
| `--node, -n` | 配置里的节点名 |
| `--server, -s` | `ws://` 或 `wss://` 完整 URL。指定站点时还可使用 `tls://`、`tcp://`、`quic://` 加主机与端口 |
| `--token, -t` | 共享密钥（**只进 E2E KDF，永不进 HTTP**） |
| `--local, -l` | 本地监听，`2222` / `127.0.0.1:2222` / `0.0.0.0:2222` |
| `--remote, -r` | 服务器本机目标（须在白名单内） |
| `--no-reconnect` | 握手失败不重试 |
| `--insecure, -k` | 跳过 TLS 证书校验（仅开发） |
| `--daemon, -d` | 脱离终端后台运行（`start` / `up`） |
| `--no-probe` | `up` 时跳过启动探测 |
| `--json` | `status` 输出 JSON |
| `-v` / `-q` | 详细 / 安静日志 |

### SSH 示例（嵌入 Demo）

```bash
# 1) 服务器：跑带 Veil 的 WebAPI（22 不对外暴露）
dotnet run --project samples/Veil.Demo

# 2) 笔记本
export VEIL_TOKEN=dev-change-me
./veil client \
  -s ws://127.0.0.1:5080/api/v1/stream \
  -t "$VEIL_TOKEN" \
  -l 2222 \
  -r 127.0.0.1:22

# 3) 另一终端
ssh -p 2222 youruser@127.0.0.1
```

形态 B/C 只改 `--server` 的主机与端口；协议与参数相同。

### 形态 A + 外置 nginx（可选）

仅当 **A 嵌入** 且 nginx 对外反代 WebAPI 时，需要 WebSocket 升级。可用整段 API 前缀（避免单独挖隧道 location）：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

location /api/ {
    proxy_pass         http://127.0.0.1:18080;
    proxy_http_version 1.1;
    proxy_set_header   Upgrade $http_upgrade;
    proxy_set_header   Connection $connection_upgrade;
    proxy_set_header   Host $host;
    proxy_set_header   X-Real-IP $remote_addr;
    proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering    off;
}
```

形态 B：隧道走 `Veil.Sidecar` 独立端口，一般**不必**经此 nginx。  
形态 C：对外不需要隧道 location；内网 nginx 见 `samples/Veil.Edge/deploy/nginx.example.conf`。

---

## 开发与回归测试

在仓库根目录执行。基础测试使用 .NET 8 SDK，多站点管理工具使用 Python 3.10+，可选的 QUIC DATAGRAM 辅助程序使用 Go 1.26。

```sh
dotnet build Veil.sln -c Release
dotnet test Veil.sln -c Release --no-build
python3 -B -m unittest discover -s deploy/multisite -p 'test_*.py'
go vet -C tools/veil-dgram -mod=readonly ./...
```

本地缺少原生 QUIC、辅助程序或对应驱动时，部分平台用例会直接返回。要验证实际数据路径，请按 [Mesh Linux 工作流](.github/workflows/mesh.yml) 准备依赖并设置 `VEIL_REQUIRE_QUIC=1` 和 `VEIL_REQUIRE_DGRAM=1`。驱动、网络命名空间和服务启停实验只在隔离的测试机上运行。

提交到 `main` 或向它发起 PR 时，CI 会运行 Linux 与 Windows 传输测试、双 NAT 恢复、三站点负载和 [x64、ARM64 网关验收](.github/workflows/gateways.yml)。需要延长三站点测试时，按[长稳验收](docs/multisite.md#长稳验收)手动指定时长。

## 本地快速验证（无 SSH 也行）

用本机任意 TCP 服务代替 22：

```bash
# 终端 A — 假目标
python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",9022));s.listen(1);c,_=s.accept();
import sys
while True:
 d=c.recv(4096)
 if not d:break
 c.sendall(d)' &

# 把 Demo 白名单加上 127.0.0.1:9022 后启动 Demo
# 终端 B
dotnet run --project samples/Veil.Demo --urls http://127.0.0.1:5080

# 终端 C
dotnet run --project src/Veil.Client -- client \
  -s ws://127.0.0.1:5080/api/v1/stream -t dev-change-me -l 19022 -r 127.0.0.1:9022

# 终端 D
echo hello | nc -q1 127.0.0.1 19022
```

---

## 安全说明

1. **Token**：生产必须设置长随机 Token；**只**绑定 E2E 会话密钥，代码路径上不存在 Header/Query 发送。  
2. **E2E**：WS 内 AES-GCM，WAF 即使卸 TLS 也读不到目标与 TCP 内容。  
3. **白名单**：`AllowedTargets` 默认仅 loopback:22，切勿配成开放代理。  
4. **TLS**：公网仍建议 `wss://`（保护升级元数据与流量形态）；E2E 与 TLS 互补而非互斥。  
5. **隐蔽性**：路径可改成与现有 API 一致；升级请求无鉴权头；帧内无产品名字符串。  
6. **权限**：隧道只能打到服务器本机白名单端口。  
7. **进程分离**：B 的 `Veil.Sidecar` 端口防火墙收紧；C 的 Backend / 内网 nginx 绑 loopback，仅 Edge（或 LB→Edge）对外。

---

## 依赖与目标框架

- .NET 8（也可用 .NET 9 改 `TargetFramework`）
- **Veil.Server**（NuGet）：仅 `FrameworkReference` → `Microsoft.AspNetCore.App`，无额外包依赖
- Client：仅 BCL（`ClientWebSocket` / `TcpListener`）
- Sidecar 样例：仅 `Veil.Server`，无反代、无业务 API
- Edge 样例：额外引用 `Yarp.ReverseProxy`（**仅 sample**，不进入 Server 包）
- Backend 样例：纯 ASP.NET Core，无 Veil 引用

---

## License

MIT — 见根目录 [`LICENSE`](LICENSE)。
