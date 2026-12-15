@echo off
echo Starting DDoS Test with admin privileges...
powershell -Command "Start-Process cmd -Verb RunAs -ArgumentList '/k cd /d %~dp0 && .\\.venv\\Scripts\\activate && python tests/ddos_test.py && pause'"
if %errorlevel% neq 0 (
    echo Failed to start DDoS test with admin privileges
    pause
)
