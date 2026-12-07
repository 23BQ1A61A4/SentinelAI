@echo off
cd /d "%~dp0"
title SentinelAI - Control Catalogue & Threat Mapping Validator
color 0a

echo =====================================================================
echo      RUNNING SENTINELAI CONTROL CATALOGUE & THREAT VALIDATION
echo =====================================================================
echo Current Directory: %CD%
echo.

set PYCMD=python
where python >nul 2>&1
if %errorlevel% neq 0 (
    set PYCMD=py
)

%PYCMD% validator.py

echo.
pause
