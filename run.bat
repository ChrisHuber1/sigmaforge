@echo off
REM SigmaForge launcher (Windows). Double-click or run from a terminal.
cd /d "%~dp0"
echo Starting SigmaForge on http://127.0.0.1:8807 ...
venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8807
pause
