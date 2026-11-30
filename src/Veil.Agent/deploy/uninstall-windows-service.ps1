﻿param(
  [string]$InstallDir = "C:\Veil\Agent",
  [string]$ServiceName = "VeilAgent",
  [switch]$RemoveFiles
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "请以管理员身份运行 PowerShell 执行卸载脚本。"
}

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
  Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
  sc.exe delete $ServiceName | Out-Null
  Write-Host "已卸载服务：$ServiceName"
} else {
  Write-Host "未找到服务：$ServiceName"
}

if ($RemoveFiles -and (Test-Path $InstallDir)) {
  Remove-Item $InstallDir -Recurse -Force
  Write-Host "已删除目录：$InstallDir"
}
