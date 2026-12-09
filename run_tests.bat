@echo off
cd /d "%~dp0"
title SentinelAI - Automated Test Suite Runner
color 0a

echo =====================================================================
echo           SENTINELAI ENTERPRISE - AUTOMATED TEST SUITE
echo =====================================================================
echo Current Directory: %CD%
echo.

if exist ".venv\Scripts\python.exe" (
    set "PYCMD=.venv\Scripts\python.exe"
) else (
    set "PYCMD=python"
    where python >nul 2>&1
    if errorlevel 1 (
        set "PYCMD=py"
    )
)

echo [1/3] Running Security Control Catalogue Integrity Validator...
%PYCMD% modules/security_control_catalogue/validator.py

echo.
echo [2/3] Running Pytest Unit & Integration Test Suites...
%PYCMD% -m pytest backend/tests -v --tb=short

if %errorlevel% equ 0 (
    echo.
    echo =====================================================================
    echo [SUCCESS] ALL TESTS PASSED SUCCESSFULLY!
    echo =====================================================================
) else (
    echo.
    echo [WARNING] Some tests encountered issues. Review log output above.
)

echo.
echo [3/3] Test Execution Completed.
echo.
pause
