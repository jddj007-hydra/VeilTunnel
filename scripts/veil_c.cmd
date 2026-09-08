@echo off
setlocal
set "VEIL=%~dp0veil.exe"
if not exist "%VEIL%" set "VEIL=veil.exe"

if "%~1"=="" goto start
if /I "%~1"=="up" goto passthru
if /I "%~1"=="down" goto passthru
if /I "%~1"=="status" goto passthru
if /I "%~1"=="list" goto passthru
if /I "%~1"=="ls" goto passthru
if /I "%~1"=="nodes" goto passthru
if /I "%~1"=="init" goto passthru
if /I "%~1"=="help" goto passthru
if /I "%~1"=="start" goto passthru
if /I "%~1"=="service" goto passthru
if /I "%~1"=="svc" goto passthru
if /I "%~1"=="-h" goto passthru
if /I "%~1"=="--help" goto passthru

:start
"%VEIL%" start %*
exit /b %ERRORLEVEL%

:passthru
"%VEIL%" %*
exit /b %ERRORLEVEL%
