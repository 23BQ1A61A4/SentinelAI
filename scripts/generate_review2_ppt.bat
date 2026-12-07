@echo off
cd /d "%~dp0\.."
echo ============================================================================
echo SentinelAI (AIML-B05) - Generate / Edit Review 2 Criterion 3 PowerPoint
echo ============================================================================
python -c "import pptx" 2>nul
if errorlevel 1 (
    echo Installing python-pptx...
    pip install python-pptx
)
if "%~1"=="" (
    python scripts\generate_review2_ppt.py
) else (
    python scripts\generate_review2_ppt.py --template "%~1"
)
echo.
echo Output written to AIML-B05_Review2_Criterion3.pptx
pause
