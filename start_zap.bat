@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Run run.bat once to prepare the Python environment.
    exit /b 1
)
".venv\Scripts\python.exe" scripts\zap_service.py
