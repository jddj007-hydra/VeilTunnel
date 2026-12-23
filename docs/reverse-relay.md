# 形态 D：反向中继（Reverse Relay）

适用于**目标服务器位于客户内网 / NAT 后、没有公网 IP，但能出站访问外网**的场景（例如展厅现场服务器、门店/工控主机）。

无需改动客户路由器、无需在公网裸开 `3389` / `22` 端口，也不与任何业务进程（如站点 WebAPI / 展厅服务端）耦合——重启或升级业务服务端时，远程桌面与 SSH 通道完全不断。

---

## 1. 架构总览

本页以 WSS 部署为例。需要原生 TLS、TCP、QUIC、混合接入或 UDP 转发时，请参阅[传输配置](relay-transports.md)。

```text
[你 / 运维 / 客户电脑]                 [公网中转 Veil.Relay]                  [客户内网服务器（无公网 IP）]
                                        仅对外开放 :443 (wss)
  mstsc ──► 127.0.0.1:13389
              │
         veil / veil rdp ───wss───►   校验用户与权限(站点+端口)   ◄───wss长连───  Veil.Agent（独立系统服务）
                                      通过控制通道下发 Dial                         ├── 校验本地 AllowedTargets
                                      配对 Data WS 后盲转发                         ├── 校验 E2E Open == Dial.Target
                                                                                    └── TCP ──► 127.0.0.1:3389 (RDP)
                                                                                                127.0.0.1:22   (SSH)
                                                                                                (可选)内网终端:3389
```

### 核心特性

1. **公网零裸端口**：中转机对外仅开放 `443`（HTTPS/WSS），`3389` 与 `22` 永远只映射到运维/客户自己电脑的 `127.0.0.1`，彻底杜绝公网扫爆。
2. **与业务进程完全隔离**：`Veil.Agent` 作为独立 Windows 服务（`VeilAgent`，开机未登录即可自启）或 Linux `systemd` 服务运行，你可以放心地通过它去停机、覆盖文件、升级和重启客户机上的业务服务端。
3. **多租户分级赋能与即时吊销**：
   - `Veil.Relay` 支持按 **站点（Site）** 与 **用户（User）** 分权，每个用户独立 `Token`、可访问站点列表（`AllowedSites`）、可访问端口白名单（`AllowedTargets`）、并发上限与过期时间（`ExpiresAt`）。
   - 编辑 `Veil.Relay` 的 `appsettings.json` **自动热重载**：新增客户、禁用/过期账号或轮换密钥会**立即断开被吊销用户的活动会话**，且**不影响其他在线站点和运维连接**，无需重启中转服务。
4. **双重白名单 + 防目标替换 + 端到端加密**：
   - HTTP 升级请求不带任何密钥头或查询参数；所有鉴权都在临时 ECDH AES-256-GCM 信道内用绑定握手摘要的 `HMAC-SHA256` 证明完成（防重放、明文密钥永不上网）。
   - 配对完成后，`Veil.Client` 与 `Veil.Agent` 直接端到端建立新的 P-256 ECDH + AES-256-GCM 隧道（中转机仅盲转密文帧）；如配置了可选的 `E2eToken`，即使中转机本身也无法中间人解密。
   - `Veil.Agent` 拒绝 `*` 通配符配置，且强制校验 E2E `Open` 中的目标必须与中转授权的 `Dial.Target` 一致，防止越权切换端口。

---

## 2. 三端部署指南

### 2.1 公网中转机：`Veil.Relay`

部署在一台有公网 IP 的轻量云主机（Linux 推荐，2C2G 即可支撑几十个展厅同时在线）：

```bash
# 1. 发布
dotnet publish src/Veil.Relay/Veil.Relay.csproj -c Release -r linux-x64 --self-contained true -o /opt/veil/relay

# 2. 编辑 /opt/veil/relay/appsettings.json，替换所有随机 Token（openssl rand -hex 32）
chmod 600 /opt/veil/relay/appsettings.json

# 3. 安装 systemd 服务 + Nginx 443 反代（见 src/Veil.Relay/deploy/）
sudo cp src/Veil.Relay/deploy/veil-relay.service /etc/systemd/system/
sudo systemctl enable --now veil-relay
```

典型 `appsettings.json` 分权示例：

```json
{
  "Urls": "http://127.0.0.1:18090",
  "VeilRelay": {
    "Path": "/api/v1/stream",
    "AdminPath": "/admin/sites",
    "AdminToken": "replace-with-admin-api-secret",
    "Sites": [
      {
        "Id": "zhihui-01",
        "DisplayName": "知汇标准馆主服务器",
        "Token": "replace-with-site-01-secret",
        "Enabled": true,
        "MaxSessions": 32
      }
    ],
    "Users": [
      {
        "Name": "admin",
        "Token": "replace-with-admin-secret",
        "Enabled": true,
        "AllowedSites": ["*"],
        "AllowedTargets": ["*"]
      },
      {
        "Name": "ops-zhang",
        "Token": "replace-with-ops-secret",
        "Enabled": true,
        "AllowedSites": ["zhihui-01"],
        "AllowedTargets": ["127.0.0.1:3389", "127.0.0.1:22"]
      },
      {
        "Name": "customer-zhihui",
        "Token": "replace-with-customer-secret",
        "Enabled": true,
        "ExpiresAt": "2027-12-31T23:59:59+08:00",
        "AllowedSites": ["zhihui-01"],
        "AllowedTargets": ["127.0.0.1:3389"],
        "MaxSessions": 4
      }
    ]
  }
}
```

巡检在线站点（不返回任何密钥）：

```bash
curl -s -H "Authorization: Bearer replace-with-admin-api-secret" http://127.0.0.1:18090/admin/sites | jq
```

---

### 2.2 客户内网服务器：`Veil.Agent`（Windows 服务 / Linux）

#### Windows 服务器（推荐独立部署到 `C:\Veil\Agent`）

1. 在构建机发布自包含包（客户机无需装 .NET）：
   ```bash
   SELF_CONTAINED=true ./scripts/publish-reverse-relay.sh
   # 产物在 artifacts/dist/agent-win-x64/
   ```
2. 把 `agent-win-x64/` 拷到客户服务器，以**管理员 PowerShell** 运行：
   ```powershell
   .\install-windows-service.ps1 `
     -RelayUrl "wss://relay.example.com/api/v1/stream" `
     -SiteId "zhihui-01" `
     -Token "replace-with-site-01-secret" `
     -AllowedTargets @("127.0.0.1:3389", "127.0.0.1:22") `
     -EnableRdp
   ```
   - 自动安装独立服务 `VeilAgent`（开机自启、异常 5 秒自动重启、配置文件仅 `SYSTEM` 与 `Administrators` 可读）。
   - `-EnableRdp` 仅在系统内开启远程桌面 + NLA，**不会放开局域网/公网入站 3389 防火墙**。
   - 若客户现场服务器是 **Windows 家庭版**，脚本会自动发出警告（家庭版无 3389 RDP 服务端，建议升专业版，或启用 OpenSSH 22 端口）。
   - 客户如需临时关闭远程通道，只需在 `C:\Veil\Agent\appsettings.json` 中把 `"Enabled": false` 保存（热重载立即断开），或执行 `Stop-Service VeilAgent`。

#### Linux 服务器

```bash
sudo cp src/Veil.Agent/deploy/veil-agent.service /etc/systemd/system/
# 编辑 /opt/veil/agent/appsettings.json 后：
sudo systemctl enable --now veil-agent
```

---

### 2.3 客户与运维电脑：`veil` 客户端 + `mstsc`

#### 给客户的一键远程桌面包（Windows）

从 `artifacts/dist/client-win-x64/` 拷出 3 个文件打 zip 发给客户：
- `veil.exe`
- `launch-rdp.cmd`
- `veil.json`（填入该客户的 `site`、`user`、`token`）：

```json
{
  "default": "zhihui-rdp",
  "nodes": {
    "zhihui-rdp": {
      "server": "wss://relay.example.com/api/v1/stream",
      "site": "zhihui-01",
      "user": "customer-zhihui",
      "token": "replace-with-customer-secret",
      "local": 13389,
      "remote": "127.0.0.1:3389"
    }
  }
}
```

客户只需**双击 `launch-rdp.cmd`**（或在命令行执行 `veil rdp`）：
1. 自动探测中转、密钥、现场服务器在线状态与本机 `3389` 是否监听（离线或权限过期会立刻给出明确报错）；
2. 隧道就绪后自动拉起 Windows `mstsc.exe /v:127.0.0.1:13389`；
3. 关闭远程桌面窗口后自动清理退出隧道。

#### 运维多站点常驻模式

运维可在 `~/.config/veil/config.json`（Windows：`%APPDATA%\veil\config.json`）里配多个客户站点：

```bash
veil_c up -d         # 后台同时启动所有 enabled 节点并自动探测在线状态
veil_c status        # 一眼查看每个客户站点是否在线、端口映射是否正常
mstsc /v:127.0.0.1:13389
ssh -p 2222 admin@127.0.0.1
```

命令行免配置直连（临时应急）：

```bash
veil client \
  -s wss://relay.example.com/api/v1/stream \
  --site zhihui-01 \
  --user ops-zhang \
  -t "$VEIL_USER_TOKEN" \
  -l 13389 \
  -r 127.0.0.1:3389
```

---

## 3. 协议简述（Wire Spec）

1. **Phase 1 — Relay 传输握手**（所有连接统一走 `VeilRelay:Path`）：
   - `Peer → Relay`: `[0x10][u16be spkiLen][P-256 SPKI]`
   - `Relay → Peer`: `[0x11][u16be spkiLen][P-256 SPKI][16B salt]`
   - 计算 `transcriptHash = SHA-256(clientHello || serverHello)`，HKDF info = `"veil-relay-v1"` 派生临时 AES-256-GCM 密钥。
2. **Phase 2 — 加密控制帧**（密封帧，HMAC-SHA256 绑定 `transcriptHash`）：
   - `0x20 AgentRegister`：Agent 注册控制通道；后续 `0x24 Ping` / `0x25 Pong` 心跳保活。
   - `0x21 ClientConnect`：Client 鉴权并请求 `(site, target)`；Relay 校验用户/站点权限后通过控制通道向 Agent 下发 `0x22 RelayDial`（携带一次性 `sid` 与 32B 随机 `attachKey`）。
   - `0x26 AgentDialReject`：Agent 本地拒绝时立即通知 Relay，Client 无需等超时。
   - `0x23 AgentAttach`：Agent 另起一条出站 Data WS 认领 `sid`，Relay 先向 Agent、再向 Client 返回密封 `0x02 StatusOk("paired")`。
3. **Phase 3 — 盲转发 + 端到端加密**：
   - Relay 退出协议解析，使用池化缓冲直接双工转发原始 WS 帧。
   - Client 与 Agent 端到端完成标准 Veil 握手（info = `"veil-v1"`，可混入可选 `E2eToken`）→ 密封 `0x01 Open`（Agent 强制校验 `open.t == dial.target` 且命中本地 `AllowedTargets`）→ 密封 `0x02 StatusOk` → 密封 TCP 双向载荷。
