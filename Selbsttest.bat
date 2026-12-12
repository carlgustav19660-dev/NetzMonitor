@echo off
rem Prueft, ob die Aufzeichnung funktioniert (fordert Administratorrechte an)
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
python main.py --selbsttest
pause
