@echo off
chcp 65001
cd /d "%~dp0"
call .venv\Scripts\activate
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
pause