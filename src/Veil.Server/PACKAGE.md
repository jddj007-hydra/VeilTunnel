# Veil.Server

将 WebSocket 到 TCP 的端口转发嵌入 ASP.NET Core。宿主进程重启时，现有隧道也会断开。需要独立生命周期时，参见[项目文档](https://github.com/jddj007-hydra/VeilTunnel#readme)中的 Sidecar、Edge 和反向中继方案。

## 嵌入应用

将包添加到 ASP.NET Core 项目。若使用本地包，按[安装步骤](https://github.com/jddj007-hydra/VeilTunnel/blob/main/README.md#安装)指定包目录。启动前通过受控配置提供 `Veil:Token`，环境变量名为 `Veil__Token`。

```csharp
using Veil.Server;

var builder = WebApplication.CreateBuilder(args);
if (string.IsNullOrWhiteSpace(builder.Configuration["Veil:Token"]))
    throw new InvalidOperationException("Set Veil__Token before startup.");
builder.Services.AddVeil(builder.Configuration);

var app = builder.Build();
app.UseWebSockets();
app.UseVeil();
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
app.Run();
```

默认 WebSocket 路径为 `/api/v1/stream`。普通 HTTP 请求访问此路径应返回 400，`/health` 返回 200 只表示宿主可用。需要验证隧道时，请用匹配的客户端访问获准的测试服务。

## 升级时核对目标列表

省略 `Veil:AllowedTargets` 时默认只允许回环地址的 22 端口。显式列表会替换内置目标。若仍需 SSH，请把 22 端口写入清单。只有一个 JSON 来源时，空数组表示拒绝全部目标。

ASP.NET Core 会按索引合并不同来源的配置。仅用环境变量覆盖第 0 项时，文件里的第 1 项及后续条目仍会生效。建议在同一来源维护完整列表。
