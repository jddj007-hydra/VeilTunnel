﻿param(
  [string]$Package = "$PSScriptRoot\agent",
  [string]$InstallDir = "C:\Veil\Agent",
  [string]$ServiceName = "VeilAgent",
  [string]$RelayUrl = "",
  [string]$SiteId = "",
  [string]$Token = "",
  [string[]]$AllowedTargets = @(),
  [switch]$EnableRdp
)

$ErrorActionPreference = "Stop"

# 必须以管理员身份运行
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "请以管理员身份运行 PowerShell 执行本安装脚本。"
}

if (-not (Test-Path "$Package\veil-agent.exe")) {
  throw "在 $Package 下未找到 veil-agent.exe，请先发布 Veil.Agent（win-x64）或通过 -Package 指定目录。"
}

# 保留已有 appsettings.json（升级不覆盖现场密钥）
$cfgPath = Join-Path $InstallDir "appsettings.json"
$stash = $null
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
  Write-Host "停止已有服务 $ServiceName ..."
  Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
}

if (Test-Path $cfgPath) {
  $stash = Join-Path ([IO.Path]::GetTempPath()) ("veil-agent-cfg-" + [guid]::NewGuid().ToString("N") + ".json")
  Copy-Item $cfgPath $stash -Force
}

New-Item -ItemType Directory -Force $InstallDir | Out-Null
try {
  Copy-Item "$Package\*" $InstallDir -Recurse -Force
} finally {
  if ($stash -and (Test-Path $stash)) {
    Copy-Item $stash $cfgPath -Force
    Remove-Item $stash -Force -ErrorAction SilentlyContinue
    Write-Host "已保留现有配置文件：$cfgPath"
  }
}

# 若命令行传入了 RelayUrl / SiteId / Token / AllowedTargets，则写入配置
if ($RelayUrl -or $SiteId -or $Token -or $AllowedTargets.Count -gt 0) {
  $doc = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if (-not $doc.VeilAgent) { $doc | Add-Member -NotePropertyName VeilAgent -NotePropertyValue ([pscustomobject]@{}) }
  if ($RelayUrl) { $doc.VeilAgent.RelayUrl = $RelayUrl }
  if ($SiteId)   { $doc.VeilAgent.SiteId = $SiteId }
  if ($Token)    { $doc.VeilAgent.Token = $Token }
  if ($AllowedTargets.Count -gt 0) { $doc.VeilAgent.AllowedTargets = $AllowedTargets }
  $json = $doc | ConvertTo-Json -Depth 10
  [IO.File]::WriteAllText($cfgPath, $json, (New-Object Text.UTF8Encoding($false)))
  Write-Host "已更新配置：$cfgPath"
}

# 收紧配置文件 ACL：仅允许 SYSTEM 与 Administrators 访问
icacls $cfgPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "设置 $cfgPath 权限失败（icacls 退出码 $LASTEXITCODE）" }

# 注册独立 Windows 服务（开机自动启动、与业务服务端完全隔离）
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
  sc.exe delete $ServiceName | Out-Null
  Start-Sleep -Seconds 2
}

$binPath = "`"$InstallDir\veil-agent.exe`" --windows-service"
New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName "Veil 反向运维隧道代理" -StartupType Automatic | Out-Null
sc.exe description $ServiceName "独立反向 WebSocket 隧道代理（仅主动出站连接中转服务器，不依赖业务服务生命周期）。" | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

# 可选：开启本机远程桌面（不放开公网入站，仅允许经本机回环隧道连接）
if ($EnableRdp) {
  $edition = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue).EditionID
  if ($edition -match "Core|Home") {
    Write-Warning "当前系统为家庭版（$edition），Windows 家庭版不支持 3389 远程桌面服务端！建议改用专业版/企业版，或安装 OpenSSH Server（22 端口）。"
  } else {
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 1
    Set-Service -Name TermService -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name TermService -ErrorAction SilentlyContinue
    Write-Host "已开启本机远程桌面（NLA 认证），未开放局域网/公网入站防火墙端口。"
  }
}

# 检查配置是否仍为占位口令
$cfg = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($cfg.VeilAgent.Token -match "change-me" -or -not $cfg.VeilAgent.Token) {
  Write-Warning "检测到 $cfgPath 中的 Token 仍为占位值，请修改后执行：Start-Service $ServiceName"
} else {
  Start-Service $ServiceName
  Start-Sleep -Seconds 1
  $svc = Get-Service $ServiceName
  Write-Host "服务 $ServiceName 状态：$($svc.Status)"
}

# 检查本机常见远程端口监听状态
Write-Host ""
Write-Host "本机远程端口自检："
foreach ($item in @(@("RDP 远程桌面", 3389), @("OpenSSH", 22))) {
  $listening = Get-NetTCPConnection -LocalPort $item[1] -State Listen -ErrorAction SilentlyContinue
  if ($listening) {
    Write-Host ("  [OK] {0} (TCP {1}) 正在监听" -f $item[0], $item[1]) -ForegroundColor Green
  } else {
    Write-Host ("  [--] {0} (TCP {1}) 未监听" -f $item[0], $item[1]) -ForegroundColor Yellow
  }
}
Write-Host ""
Write-Host "常用命令：Get-Service $ServiceName | Restart-Service $ServiceName | Stop-Service $ServiceName"
