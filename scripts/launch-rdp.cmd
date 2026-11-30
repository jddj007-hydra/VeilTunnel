@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist "%~dp0veil.exe" (
  echo [错误] 当前目录下未找到 veil.exe。
  pause
  exit /b 1
)

if not exist "%~dp0veil.json" (
  echo [错误] 当前目录下未找到 veil.json 配置文件。
  echo 请先将 veil.json.example 复制为 veil.json 并填入分配的站点与密钥。
  pause
  exit /b 1
)

echo 正在建立加密远程隧道并启动 Windows 远程桌面 (mstsc)...
echo.
"%~dp0veil.exe" rdp %* --config "%~dp0veil.json"
set RC=%ERRORLEVEL%
if not "%RC%"=="0" (
  echo.
  echo [失败] 隧道未能建立（退出码 %RC%），请检查上方报错信息或联系运维人员。
  pause
)
exit /b %RC%
