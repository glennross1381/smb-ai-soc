@echo off
title SMB AI ^& Security System - Local Dashboard (127.0.0.1:8091)
cd /d "%~dp0"

set "PORT=8091"
set "DASH_URL=http://127.0.0.1:%PORT%"
set "WIN_VENV=%USERPROFILE%\.smb-ai-soc-venv"
if not exist "%WIN_VENV%\Scripts\python.exe" (
    echo [*] Creating Windows virtual environment outside synced repo directory at %WIN_VENV% ...
    where uv >nul 2>&1
    if %errorlevel%==0 (
        uv venv "%WIN_VENV%"
        uv pip install --python "%WIN_VENV%\Scripts\python.exe" -e .
    ) else (
        python -m venv "%WIN_VENV%"
        "%WIN_VENV%\Scripts\python.exe" -m pip install -e .
    )
)

echo [*] Starting SMB AI ^& Security Dashboard on %DASH_URL% ...
start "" /b powershell -NoProfile -ExecutionPolicy Bypass -Command "for ($i=0; $i -lt 60; $i++) { try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', %PORT%); $c.Close(); Start-Process '%DASH_URL%'; exit 0 } catch { Start-Sleep -Milliseconds 250 } }"
"%WIN_VENV%\Scripts\python.exe" -m smb_ai_soc.orchestrator --web --host 127.0.0.1 --port %PORT%
pause
