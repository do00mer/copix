@echo off
setlocal
cd /d "%~dp0"
title Sentinel AI

if not exist ".venv\Scripts\python.exe" (
  echo [ERROR] .venv was not found. Run install.bat first.
  pause
  exit /b 1
)

set "HOST=127.0.0.1"
set "PORT=8000"
if not "%SENTINEL_HOST%"=="" set "HOST=%SENTINEL_HOST%"
if not "%SENTINEL_PORT%"=="" set "PORT=%SENTINEL_PORT%"

echo Starting Sentinel AI at http://%HOST%:%PORT%/
echo Press Ctrl+C to stop.
start "" powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 3; Start-Process 'http://%HOST%:%PORT%/'"

".venv\Scripts\python.exe" -m uvicorn sentinel.api:app --host %HOST% --port %PORT%
if errorlevel 1 pause
