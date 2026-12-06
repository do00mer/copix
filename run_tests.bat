@echo off
setlocal
cd /d "%~dp0"
title Sentinel AI - Tests

if not exist ".venv\Scripts\python.exe" (
  echo [ERROR] .venv was not found. Run install.bat first.
  pause
  exit /b 1
)

".venv\Scripts\python.exe" -m pytest -q
pause
