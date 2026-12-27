# 形态 D：反向中继（Reverse Relay）

适用于**目标服务器位于客户内网 / NAT 后、没有公网 IP，但能出站访问外网**的场景（例如展厅现场服务器、门店/工控主机）。

Agent 主动出站，客户侧可以关闭公网入站的 RDP 和 SSH。将 Agent 与业务服务分开运行后，单独重启业务服务通常不会中断管理通道。主机重启、网络故障或终止 Agent 仍会断开连接。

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

### 部署前核对

1. **入口与监听。** 本例由反向代理对外提供 443 端口。RDP 和 SSH 在客户端绑定回环地址。核对两侧防火墙及实际监听地址。
2. **进程生命周期。** 将 Agent 安装为独立 Windows 服务（`VeilAgent`）或 Linux systemd 服务。重启业务前先验证管理通道。
3. **访问范围。** 为每个用户分配独立令牌，配置允许的站点、目标、并发上限和过期时间。Relay 校验站点和用户权限，Agent 还要核对本地的 `AllowedTargets` 和请求目标。Agent 禁止 `*` 通配符。
4. **凭据管理。** 站点和用户令牌用于中继认证。Relay 获取站点和目标信息，配对后转发加密的业务帧。若启用 `E2eToken`，只向对应 Client 和 Agent 分发。管理 API 使用单独的 `AdminToken`。
5. **撤权验证。** Relay 重载配置时会重新检查注册和活动会话。禁用用户、轮换密钥或缩减权限后，检查各台 Relay 的重载日志、旧会话终止情况、重新连接结果及未变更站点的可用性。详见[运维指南](operations.md)。

---

## 2. 三端部署指南

### 2.1 公网中转机：`Veil.Relay`

部署在 Client 和 Agent 都能访问的主机上。容量取决于会话数、流量和中继占比，先用实际业务负载测试。以下服务模板使用 `veil:veil`。使用有权写入新发布目录的管理员账户执行发布。安装前确认该系统账户和组存在，程序目录由管理员控制。若已有服务，先备份配置，在新目录发布并安排切换。

```bash
# 1. 发布
dotnet publish src/Veil.Relay/Veil.Relay.csproj -c Release -r linux-x64 --self-contained true -o /opt/veil/relay

# 2. 按授权清单替换站点、用户及管理令牌，删除未使用的示例条目
sudoedit /opt/veil/relay/appsettings.json
# 文件归管理员所有，只允许受信任的服务组读取
sudo chown root:veil /opt/veil/relay/appsettings.json
sudo chmod 0640 /opt/veil/relay/appsettings.json
sudo -u veil test -r /opt/veil/relay/appsettings.json || exit 1

# 3. 安装 systemd 服务 + Nginx 443 反代（见 src/Veil.Relay/deploy/）
sudo cp src/Veil.Relay/deploy/veil-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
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

从仓库根目录使用 Python 3.10+ 巡检本机授权目录。将 AdminToken 单独保存在管理员可读的 `/secure/admin.token` 中，文件权限设为 0600。此命令只适合在 Relay 本机查询回环地址。远程查询使用校验证书的 HTTPS，详见[发现与部分失败处理](operations.md#从已授权的-relay-发现站点)。

```bash
python3 -B deploy/multisite/discover.py --source http://127.0.0.1:18090/admin/sites /secure/admin.token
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

下例适用于新的 Linux x64 端口转发节点。先创建独立的 `veil` 账户和组。使用有权写入新发布目录的管理员账户执行发布，保留程序的执行权限。程序和所在目录由管理员控制。需要 TUN 的网关另用[多站点单元](multisite.md)。

```bash
dotnet publish src/Veil.Agent/Veil.Agent.csproj -c Release -r linux-x64 --self-contained true -o /opt/veil/agent
# 启动前填写 RelayUrl、SiteId、站点令牌和获准的目标。需要时配置独立 E2eToken
sudoedit /opt/veil/agent/appsettings.json
sudo chown root:veil /opt/veil/agent/appsettings.json
sudo chmod 0640 /opt/veil/agent/appsettings.json
sudo -u veil test -r /opt/veil/agent/appsettings.json || exit 1
sudo cp src/Veil.Agent/deploy/veil-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now veil-agent
```

确认 `journalctl -u veil-agent -n 50` 出现 `Agent online`，再到 Relay 核对站点并从 Client 访问获准目标。更新配置后再次检查文件属主与权限。

---

### 2.3 客户与运维电脑：`veil` 客户端 + `mstsc`

#### 给客户的一键远程桌面包（Windows）

在构建机执行 `SELF_CONTAINED=true ./scripts/publish-reverse-relay.sh` 才会包含运行时。默认发布需要客户机安装兼容的 .NET 运行时。脚本会重建输出子目录，先保留已有交付物或将 `OUT` 指向新目录。

取 `artifacts/dist/client-win-x64/` 中的程序和启动脚本。将 `veil.json.example` 复制为 `veil.json`，通过受控渠道单独分发各自配置。不要把实际凭据打进通用安装包。客户机上的三个文件如下。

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

在 Windows 双击 `launch-rdp.cmd` 或运行 `veil rdp`。默认会发起一次实际探测，检查配对和 Agent 到远端目标的连接。成功后启动 `mstsc.exe`，连接到本机的 13389 端口。使用远程桌面本身的凭据登录。关闭窗口后核对隧道进程是否退出，必要时按 Ctrl+C 停止。

如果 `veil up` 已在运行，`veil rdp` 会核对配置路径、节点名、本地监听地址和端口、服务入口、站点及远端目标。只有匹配的监听才会复用。`--no-probe` 只跳过连通性探测。命令行另行指定用户、令牌或证书校验选项时，客户端会尝试新建监听。若端口已被占用，用 `-l` 选择另一个空闲端口。原地改过配置或轮换令牌后，请重启对应的 `up` 进程。

#### 运维多站点常驻模式

运维可在 `~/.config/veil/config.json`（Windows：`%APPDATA%\veil\config.json`）里配多个客户站点：

```bash
veil_c up -d         # 后台同时启动所有 enabled 节点并自动探测在线状态
veil_c status        # 查看本地监听和启动探测结果。实时站点状态另查 Relay
mstsc /v:127.0.0.1:13389
ssh -p 2222 admin@127.0.0.1
```

只需临时转发一个节点时，使用预先配置的节点名。用 `tokenFile` 指向受限的用户令牌文件，避免把令牌展开到进程参数。下面的命令使用示例节点名称，按实际配置调整。

```bash
veil --config "$HOME/.config/veil/config.json" zhihui-rdp
```

---

## 3. 协议简述（Wire Spec）

1. **Phase 1 — Relay 传输握手**（本节为 WSS 示例，原生传输使用独立监听地址）：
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
