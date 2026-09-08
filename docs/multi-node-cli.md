# Veil 多节点 CLI 方案（`veil up`）

| 项 | 内容 |
|----|------|
| 状态 | 已实现（2026-09-07） |
| 范围 | 客户端 CLI：`up` / `down` / `status`、`enabled` 字段、启动探测 |
| 代码 | `src/Veil.Client/UpRunner.cs`、`StatusCommand.cs`、`TunnelClient.ProbeAsync`、`ServiceManager`、`scripts/veil_c*` |
| 不改 | `src/Veil.Server/`、隧道协议、Sidecar / Edge / Demo |
| 取代 | `docs/desktop-client.md`（Windows 托盘方案，已搁置） |

## 1. 目标

一条命令，按配置文件把该连的节点都连上；不需要 GUI。

原痛点（来自桌面方案 1.1 节）与对应解法：

| 痛点 | 解法 |
|------|------|
| 一个进程只跑一个节点，多开要多次 `veil start <name> -d` | `veil up`：一个进程跑所有 `enabled` 节点 |
| 没有增删改命令，节点只能手改 JSON | 不做。单人使用手改 JSON 够用；`list` / `status` 会把缺 Token、端口冲突等问题指出来 |
| Windows 没有托盘 / 列表开关 | 不做。按需开关用 `veil up home office` 点名启动或改 `enabled` |

## 2. 命令

```text
veil up [name...] [-d] [--no-probe]   启动所有 enabled 节点（或点名的节点），同一进程
veil down                              停掉后台 up（等价 veil service stop up）
veil status [name] [--json]            每个节点：listening / starting / running / failed / port-busy / stopped
veil service install up                登录时自动 veil up（systemd veil-up.service / Windows 任务 Veil-up）
```

- 点名启动时忽略 `enabled`，显式优先。
- `up` 已在跑时再 `up` → 报错并给出 PID，退出码 2。
- `status <name>` 退出码：0 运行中（含 `starting`），3 未运行，2 节点不存在；不带名字总是 0。
- `veil start <name>` / `veil_c <name>` / `-d` 单节点行为不变。
- `up` 接受对所有节点一致的隧道参数：`-k`、`--connect-timeout`、`--reconnect-delay`、`--reconnect` / `--no-reconnect`、`--buffer`，`-d` 时原样传给子进程。`--server` / `--token` / `--local` / `--remote` / `--node` 只对单节点有意义，`up` 直接拒绝（退出码 2），避免被静默忽略；点名请用位置参数 `veil up home`。

## 3. 配置

只加一个字段：

```json
"nodes": {
  "office": { "server": "...", "token": "...", "local": 2223, "enabled": false }
}
```

- `enabled` 默认 `true`，和其他字段一样可由 `defaults` 继承：`"defaults": { "enabled": false }` 后按节点 opt-in。
- `tokenFile` 改为**启动时**才读取；文件缺失只让该节点失败，`list` / `status` 仍能显示全部节点，并标出 `token file missing`。
- `token` / `tokenFile` 作为一组继承 `defaults`：节点自己写了任一个，就不再继承 `defaults` 的另一个。
- 旧配置无需改动。

## 4. `up` 的执行顺序

```
1. 写 veil-up.pid，随即写状态文件   → 所有节点先标 pending，status 不会把自己的监听当成 port-busy
2. 逐个绑定本地监听                → 端口占用 / Token 缺失 立刻标 failed，其他节点继续
3. 所有已绑定节点立即开始 accept   → 各节点独立 accept loop，直到 SIGTERM / Ctrl+C
4. 并行探测每个已监听节点          → WS 连接 → E2E 握手 → 密文 Open → 读状态 → 关闭；结果写回状态文件
```

探测和 accept 互不阻塞：一个节点服务器不通，其他节点的 `ssh` 不会等它超时。

探测的意义：`TunnelClient` 是懒连接（本地有连接进来才连服务器），仅「端口在听」说明不了 Token 对不对、服务器通不通。探测把这些问题提前到 `up` 那一刻：

| 探测结果 | 含义 |
|----------|------|
| `probe ok` | 服务器可达、Token 正确、服务器能连到 `remote` |
| `server rejected session (check token)` | 服务端用 PolicyViolation/`auth` 关闭 → Token 不匹配 |
| `websocket connect failed: …` | 地址、端口、TLS 等 |
| `server rejected tunnel: status=N …` | `remote` 不在白名单或连不上 |

探测失败**不撤监听**：每条真实连接仍会按 `reconnect` 设置重试。服务端看到的只是一次立即关闭的会话。`--no-probe` 关闭探测。

## 5. 运行时文件

位置：`~/.local/state/veil/`（`XDG_STATE_HOME`）/ Windows `%LOCALAPPDATA%\veil\`。

| 文件 | 写入者 | 用途 |
|------|--------|------|
| `veil-up.pid` | `up`（前台或 `-d`） | 单实例、`down` |
| `veil-up.log` | `up -d` | 各节点日志带 `[name]` 前缀；运行中每次写入都检查大小，超过 5 MB 轮转到 `.1`（长跑也不会无限增长） |
| `veil-up.status.json` | `up` | 每节点 state / probe / error；`status` 读它 |
| `veil-{name}.pid` / `.log` | `veil start <name> -d` | 不变 |

状态文件的写入都在同一把锁里完成（改节点行 + 序列化 + 原子替换），探测协程和 accept 循环并发写同一节点时不会写出半更新的行；探测成功只在节点仍为 `listening` 时清 `error`，不会盖掉 accept 循环记下的 `listener stopped` 原因。

`status` 判定顺序：`up` 存活且状态文件含该节点 → 用状态文件（`pending` 显示为 `starting`）；`veil-up.pid` 存活但状态文件缺失且本地端口在监听 → `listening`（via up，probe `unknown`）；否则 `veil-{name}.pid` 存活 → `running`；否则本地端口被别的进程占 → `port-busy`；否则 `stopped`。PID 存活判定同时校验进程名是 `veil` / `veil_c`；进程名为 `dotnet` 时还要求 argv 里有某个参数的文件名正好是 `veil.dll` / `Veil.Client.dll`（Linux 读 `/proc/<pid>/cmdline`，macOS 用 `ps -o args=`，Windows 取不到就按"不是 veil"处理），`dotnet build …/Veil.Client.csproj` 这类复用了 PID 的进程不会被当成在线。`status` **不会**向隧道端口发连接（那会在服务端真的开一条会话），端口占用用 `IPGlobalProperties.GetActiveTcpListeners()` 查。

## 6. 守护与服务

- `up -d` 复用现有 `SpawnDaemon`；子进程 cwd 是家目录，因此 `--config` 会被固定成绝对路径（包括通过 `./veil.json` 找到的配置），否则子进程找不到文件。
- 子进程的节点名列表只来自 `up` 动词后面的位置参数；`service start|restart up` 等路径传空列表（= 全部 enabled），不会把 `service start` 当成节点名。
- `service install` 只写当前要装的那个单元文件（`veil.service` / `veil@.service` / `veil-up.service`），`uninstall` 删掉它（`veil@.service` 模板在还有别的实例 enabled 时保留）。
- "这个单元归 systemd 管"的判定是：单元文件存在 **且** `systemctl --user is-enabled` 或 `is-active` 成功。满足时 `up -d` 转 `systemctl --user start veil-up.service`、`down` 转 `stop`，避免和 `Restart=always` 打架；不满足（比如磁盘上只是残留了一个文件）就走 PID 文件路径，不会漏杀之前 `up -d` 起的进程。
- 单元的 `ExecStart` 在安装时固定为 `veil up`（全部 enabled）。归 systemd 管时，带节点名或隧道参数的 `up ... -d`（如 `veil up home -d`、`veil up -k -d`）直接拒绝（退出码 2）并说明原因，而不是转给 systemd 后悄悄启动另一组节点；要点名请前台 `veil up home`、改配置，或先 `veil service uninstall up`。
- `down` 杀进程后顺手删状态文件（被 kill 的进程自己清不掉）。
- Windows 下 `Kill(entireProcessTree)` 无优雅关闭；隧道是 TCP 转发，连接掉了即可，无需刷盘。

## 7. 未做 / 后续

- 节点增删改命令（`add` / `set` / `rm`）：等真有需求。做的时候注意写回丢注释、别名键（`token_file` 等）、`nodes` 数组形态、原子写。
- `veil start -d` 的 PID 文件按传入名字而非解析后的名字命名（`veil_c -d` 写 `veil.pid`，`veil start home -d` 写 `veil-home.pid`）。`up` 路径不受影响；单节点路径若要修，需兼容 `veil service stop` 无名参数的旧行为。
- 托盘 / GUI：若将来要做，直接在 `up -d` + `status --json` 之上加薄壳，不要再把隧道塞进 GUI 进程。
- DPAPI / 凭据保管箱存 Token：与现状一致，暂不做。

## 8. 验收（已在本机 Sidecar 上跑过）

1. 六节点配置（正常 / 错 Token / 端口占用 / disabled / tokenFile 缺失 / 服务器不通）`up -d` → 3 listening、2 failed、1 跳过；`status` 逐条给出原因。
2. 正常节点 `probe ok`，`curl` 经本地端口打到服务器 `/health` 成功。
3. 错 Token 节点 `probe failed: server rejected session (check token)`，监听仍在。
4. `up` 已在跑时再 `up` / `up -d` → 拒绝并给出 PID。
5. `status good` 退出码 0；`down` 后退出码 3；未知节点 2。
6. `down` 后 PID / 状态文件清除；前台 `up` 收到 SIGTERM 退出码 0 且文件清除。
7. `veil_c up` / `veil_c status` 经 wrapper 正确透传，不再被当成 `start up`。
8. 旧配置（无 `enabled`）行为不变。
