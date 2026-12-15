@echo off
echo Starting NIDS Dashboard with admin privileges...
powershell -Command "Start-Process cmd -Verb RunAs -ArgumentList '/k cd /d %~dp0 && .\\.venv\\Scripts\\activate && python -m streamlit run src/dashboard.py && pause'"
if %errorlevel% neq 0 (
    echo Failed to start dashboard with admin privileges
    pause
)
