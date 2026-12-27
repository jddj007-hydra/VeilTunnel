# 用 `veil up` 管理多个节点

一个客户端进程可同时运行配置文件中的多个节点。先用 `veil list` 检查节点名，再用 `veil up` 前台运行。另开终端执行 `veil status --json` 查看每个节点的状态。完成检查后回到前台按 Ctrl+C 停止。

本文的 `listening` 和启动探测主要描述普通端口转发。VeilNet 节点在进入重连循环前也会被记为 `listening`，即使 Relay 尚未连通。请按[网关排查步骤](operations.md#查看一台网关)核对设备、授权和业务。

## 1. 选择节点

| 需求 | 操作 |
| --- | --- |
| 启动所有启用的节点 | `veil up` |
| 临时只连接两个节点 | `veil up home office`，将名称换成已配置的节点名 |
| 保留下次启动时的选择 | 修改配置中的 `enabled`，重启后生效 |
| 后台运行并查看结果 | `veil up -d`，再用 `veil status` 检查。用 `veil down` 停止 |

## 2. 命令

```text
veil up [name...] [-d] [--no-probe]   启动所有 enabled 节点（或点名的节点），同一进程
veil down                              停掉后台 up（等价 veil service stop up）
veil status [name] [--json]            每个节点：listening / starting / running / failed / port-busy / stopped
veil service install up                登录时自动 veil up（systemd veil-up.service / Windows 任务 Veil-up）
```

- 点名启动时忽略 `enabled`，显式优先。
- `up` 已在跑时再 `up` → 报错并给出 PID，退出码 2。
- 能正常读取配置时，`status <name>` 返回 0 表示本地状态为 `starting`、`listening` 或 `running`，返回 3 表示未运行，返回 2 表示未知节点。不带名字只要成功列出节点就返回 0。
- `veil start <name>` / `veil_c <name>` / `-d` 单节点行为不变。
- `up` 接受对所有节点一致的隧道参数：`-k`、`--connect-timeout`、`--reconnect-delay`、`--reconnect` / `--no-reconnect`、`--buffer`，`-d` 时原样传给子进程。`--server` / `--token` / `--local` / `--remote` / `--node` 只对单节点有意义，`up` 直接拒绝（退出码 2），避免被静默忽略；点名请用位置参数 `veil up home`。

## 3. 配置

本例让 `office` 默认停用。使用前替换服务器地址并配置 `VEIL_TOKEN_OFFICE`。显式运行 `veil up office` 可以单独启动它。

```json
{
  "nodes": {
    "office": {
      "server": "wss://office.example.com/api/v1/stream",
      "token": "${VEIL_TOKEN_OFFICE}",
      "local": 2223,
      "enabled": false
    }
  }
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
| `transport connect failed: …` | 地址、端口、TLS 等 |
| `server rejected tunnel: status=N …` | `remote` 不在白名单或连不上 |

`probe ok` 仅记录启动当时的结果。排查时请核对 `up` 使用的配置和状态文件的更新时间。读取到有效的状态文件时，`status` 会排除其他配置路径下的 `up` 节点。修改同一路径的文件后仍须重启对应进程。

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

查询 `status` 时，客户端按下列顺序判断节点状态。

| 运行现场 | 查询结果 |
| --- | --- |
| 有活动的 `up` 快照，配置绝对路径和节点名都匹配 | 采用快照，`pending` 显示为 `starting` |
| 只有存活的 `veil-up.pid`，快照缺失或暂时不可读，本地端口正在监听 | `listening`，`via=up`，`probe=unknown`。此时无法从快照核对配置 |
| 有存活的单节点守护进程 | `running` |
| 本地端口已占用 | `port-busy` |
| 以上条件均不满足 | `stopped` |

如果 `up` 正在使用另一份配置，`status` 会向标准错误输出提示，忽略该快照，不会退回到只看 `veil-up.pid` 的判断。标准输出仍可按 `--json` 解析。旧的单节点 PID 文件只按名称索引，排查时需另外核对启动参数。

客户端会检查 PID 对应的进程名是否为 `veil` 或 `veil_c`。若进程名为 `dotnet`，还要在参数中找到文件名为 `veil.dll` 或 `Veil.Client.dll` 的项。Linux 使用 `/proc/<pid>/cmdline`，macOS 使用 `ps -o args=`。Windows 无法获取这些参数时，不认定该 `dotnet` 进程为 Veil 客户端。

`status` 使用 `IPGlobalProperties.GetActiveTcpListeners()` 检查本地端口，不会通过连接隧道来测试业务。需要确认业务时，再访问获准的测试服务。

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

## 8. 用 Sidecar 验收

1. 六节点配置（正常 / 错 Token / 端口占用 / disabled / tokenFile 缺失 / 服务器不通）`up -d` → 3 listening、2 failed、1 跳过；`status` 逐条给出原因。
2. 正常节点 `probe ok`，`curl` 经本地端口打到服务器 `/health` 成功。
3. 错 Token 节点 `probe failed: server rejected session (check token)`，监听仍在。
4. `up` 已在跑时再 `up` / `up -d` → 拒绝并给出 PID。
5. `status good` 退出码 0；`down` 后退出码 3；未知节点 2。
6. `down` 后 PID / 状态文件清除；前台 `up` 收到 SIGTERM 退出码 0 且文件清除。
7. `veil_c up` / `veil_c status` 经 wrapper 正确透传，不再被当成 `start up`。
8. 旧配置（无 `enabled`）行为不变。
