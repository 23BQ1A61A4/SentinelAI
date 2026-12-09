@echo off
cd /d "%~dp0"
title SentinelAI Unified Web Platform
where py >nul 2>&1
if errorlevel 1 (
    set "PYTHON=python"
) else (
    set "PYTHON=py -3"
)
if not exist ".venv\Scripts\python.exe" (
    echo Creating Python virtual environment...
    %PYTHON% -m venv .venv
    if errorlevel 1 goto fail
)
if not exist ".venv\website-ready" (
    echo Installing required packages. Internet needed for first setup.
    ".venv\Scripts\python.exe" -m pip install -r requirements-web.txt
    if errorlevel 1 goto fail
    echo installed>".venv\website-ready"
)
echo Opening http://127.0.0.1:8000 - leave this terminal open.
start "" "http://127.0.0.1:8000"
".venv\Scripts\python.exe" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
if errorlevel 1 goto fail
exit /b 0
:fail
echo Setup or startup failed. Check requirements-web.txt and Python installation.
pause
exit /b 1
