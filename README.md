# Veil

轻量级 .NET WebSocket ↔ TCP 隧道。

- **Server**：可嵌入现有 ASP.NET Core WebAPI 的 Middleware / Minimal API Endpoint  
- **Client**：独立控制台，本地端口经 WebSocket 转发到服务器本机 TCP（典型：`127.0.0.1:22`）

设计参考 [Chisel](https://github.com/jpillora/chisel)（客户端主动连入 + 端口转发）与 [WSTunnel](https://github.com/erebe/wstunnel) / ASP.NET Core 嵌入式 Endpoint 思路，但协议与路径刻意保持普通 API 外观，避免明显产品指纹。

> 仅用于你拥有或已获授权的主机。默认白名单只允许回环地址上的目标端口。

---

## 项目结构

```
VeilTunnel/
├── Veil.sln
├── README.md
├── src/
│   ├── Veil.Server/          # 可嵌入的 ASP.NET Core 库
│   │   ├── VeilOptions.cs
│   │   ├── Protocol.cs
│   │   ├── TunnelSession.cs
│   │   ├── VeilSessionGate.cs
│   │   ├── VeilMiddleware.cs
│   │   └── VeilExtensions.cs
│   └── Veil.Client/          # 控制台客户端 (输出 veil)
│       ├── Program.cs
│       ├── TunnelClient.cs
│       ├── Protocol.cs
│       └── ...
└── samples/
    └── Veil.Demo/            # 最小宿主示例
        ├── Program.cs
        └── appsettings.json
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

认证仍在 HTTP 升级阶段（Header / Query / Bearer）。**注意：在明文 HTTP 上，Token Header 本身仍可能被 WAF/日志看到**——生产请用 `wss://`，并避免 `--token-in-query`。

---

## 服务器端：嵌入现有 WebAPI

### 1. 引用项目

```bash
dotnet add YourWebApi.csproj reference path/to/Veil.Server/Veil.Server.csproj
```

或直接把 `src/Veil.Server` 下源码复制进解决方案。

### 2. `Program.cs`

```csharp
using Veil.Server;

var builder = WebApplication.CreateBuilder(args);

// 从配置绑定
builder.Services.AddVeil(builder.Configuration);

// 或代码配置：
// builder.Services.AddVeil(o =>
// {
//     o.Path = "/api/v1/stream";
//     o.Token = builder.Configuration["Veil:Token"]!;
//     o.TokenHeaderName = "X-Api-Key";
//     o.AllowedTargets = ["127.0.0.1:22", "127.0.0.1:3306"];
//     o.MaxSessions = 32;
// });

var app = builder.Build();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

// 二选一：
app.UseVeil();          // Middleware，路径 = Veil:Path
// app.MapVeil();       // Minimal API Endpoint
// app.MapVeil("/internal/sync"); // 自定义路径

app.MapControllers();   // 你的其它 API
app.Run();
```

### 3. `appsettings.json`

```json
{
  "Veil": {
    "Path": "/api/v1/stream",
    "Token": "use-a-long-random-secret",
    "TokenHeaderName": "X-Api-Key",
    "AllowTokenInQuery": true,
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

生产环境请用环境变量 / Secret 注入 Token，例如：

```bash
export Veil__Token="$(openssl rand -hex 32)"
```

### 配置项

| 选项 | 说明 | 默认 |
|------|------|------|
| `Path` | WebSocket 路径 | `/api/v1/stream` |
| `Token` | 共享密钥；空 = 不校验（仅建议本地调试） | `""` |
| `TokenHeaderName` | 携带 Token 的 Header 名 | `X-Api-Key` |
| `AllowTokenInQuery` | 是否允许 Query / `token` / `access_token` | `true` |
| `AllowedTargets` | 服务器侧允许的 `host:port` 白名单 | loopback:22 |
| `ConnectTimeout` | 连本机 TCP 超时 | 10s |
| `IdleTimeout` | 双向空闲超时，`00:00:00` = 不限制 | 30m |
| `BufferSize` | 单方向缓冲区 | 16384 |
| `MaxSessions` | 最大并发隧道，`0` = 不限制 | 64 |

也接受 `Authorization: Bearer <token>`。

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
| `--server, -s` | `ws://` 或 `wss://` 完整 URL |
| `--token, -t` | 与服务器共享的密钥 |
| `--token-header` | Header 名（默认 `X-Api-Key`） |
| `--token-in-query` | 改走 Query（部分代理会剥自定义头） |
| `--local, -l` | 本地监听，`2222` / `127.0.0.1:2222` / `0.0.0.0:2222` |
| `--remote, -r` | 服务器本机目标（须在白名单内） |
| `--no-reconnect` | 握手失败不重试 |
| `--insecure, -k` | 跳过 TLS 证书校验（仅开发） |
| `-v` / `-q` | 详细 / 安静日志 |

### SSH 示例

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

经反向代理（Nginx）时，记得开启 WebSocket 升级：

```nginx
location /api/v1/stream {
    proxy_pass         http://127.0.0.1:5080;
    proxy_http_version 1.1;
    proxy_set_header   Upgrade $http_upgrade;
    proxy_set_header   Connection "upgrade";
    proxy_set_header   Host $host;
    proxy_set_header   X-Api-Key $http_x_api_key;
    proxy_read_timeout 3600s;
}
```

---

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

1. **Token**：生产必须设置长随机 Token；优先 Header / Bearer，避免进访问日志的 Query。  
2. **白名单**：`AllowedTargets` 默认仅 loopback:22，切勿配置成 `0.0.0.0:*` 或内网大段，防止变成开放代理。  
3. **TLS**：公网务必 `wss://`，由 Kestrel / Nginx / 云 LB 终止 TLS。  
4. **隐蔽性**：路径、Header 名均可改成与现有 API 一致的风格；流量在 TLS 内，帧内无 `chisel`/`wstunnel`/`veil` 字符串。  
5. **权限**：隧道能访问的是 **服务器进程所在主机** 上白名单端口，请按最小权限配置。

---

## 依赖与目标框架

- .NET 8（也可用 .NET 9 改 `TargetFramework`）
- Server：仅 `FrameworkReference` → `Microsoft.AspNetCore.App`，无额外 NuGet
- Client：仅 BCL（`ClientWebSocket` / `TcpListener`）

---

## License

MIT（按需自行添加 `LICENSE` 文件）
