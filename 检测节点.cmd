@echo off
chcp 65001 >nul
title AI 节点检测
setlocal
set "CHECK_NODE="
for /f "delims=" %%N in ('where node.exe 2^>nul') do if not defined CHECK_NODE set "CHECK_NODE=%%N"
if not defined CHECK_NODE if exist "%ProgramFiles%\nodejs\node.exe" set "CHECK_NODE=%ProgramFiles%\nodejs\node.exe"
if not defined CHECK_NODE if exist "D:\Program Files\node.exe" set "CHECK_NODE=D:\Program Files\node.exe"
if not defined CHECK_NODE (
  echo 未找到 Node.js。请安装 Node.js 20 或更新版本后重试。
  pause
  exit /b 1
)
"%CHECK_NODE%" "%~dp0check.cjs" %*
echo.
pause
