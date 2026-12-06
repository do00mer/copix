@echo off
setlocal
cd /d "%~dp0"
title Sentinel AI - Installer

where python >nul 2>nul
if errorlevel 1 goto :use_py
set "PY=python"
goto :check_python

:use_py
where py >nul 2>nul
if errorlevel 1 goto :no_python
set "PY=py -3"

:check_python
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if errorlevel 1 goto :old_python

if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Creating virtual environment in .venv ...
  %PY% -m venv .venv
  if errorlevel 1 goto :fail
) else (
  echo [1/3] Virtual environment already exists.
)

echo [2/3] Installing dependencies from requirements.txt ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :fail

if not exist ".env" (
  echo [3/3] Creating .env from .env.example ...
  copy /y ".env.example" ".env" >nul
) else (
  echo [3/3] .env already exists - leaving it unchanged.
)

echo.
echo Installation complete. Start the platform with start.bat
pause
exit /b 0

:no_python
echo [ERROR] Python was not found on PATH.
echo Install Python 3.11 or newer from https://www.python.org/downloads/windows/
echo and tick "Add python.exe to PATH" during setup.
pause
exit /b 1

:old_python
echo [ERROR] Python 3.11 or newer is required.
pause
exit /b 1

:fail
echo.
echo [ERROR] Installation failed. Review the messages above.
pause
exit /b 1
