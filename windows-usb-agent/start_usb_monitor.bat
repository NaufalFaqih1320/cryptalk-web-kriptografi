@echo off
cd /d "%~dp0"
py -m pip install -r requirements.txt
py usb_agent.py
pause
