# Veil.Server

可嵌入 ASP.NET Core 的 WebSocket ↔ TCP 隧道中间件（形态 **A：嵌入**）。

```bash
dotnet add package Veil.Server
```

```csharp
builder.Services.AddVeil(builder.Configuration);
app.UseWebSockets();
app.UseVeil(); // path = Veil:Path，默认 /api/v1/stream
```

- Token **只**参与 E2E 会话密钥派生，不进 HTTP Header / Query  
- 默认白名单仅 loopback:22  
- 与业务同进程：**重启 WebAPI = 断隧道**。需要发版不断线请用形态 B（`samples/Veil.Sidecar`）或 C（`samples/Veil.Edge`），见仓库 README  

完整文档与客户端：仓库根目录 `README.md`。
