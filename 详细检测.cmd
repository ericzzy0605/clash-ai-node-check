@echo off
chcp 65001 >nul
call "%~dp0检测节点.cmd" --details %*
