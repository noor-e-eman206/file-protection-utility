@echo off
cd /d "%~dp0"
echo Installing what the app needs (first time only) ...
python -m pip install -r requirements.txt
echo Starting File Protection Utility. Your browser will open in a moment ...
python file_protection_app.py
pause