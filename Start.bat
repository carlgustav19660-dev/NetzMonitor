@echo off
rem NetzMonitor starten (fordert Administratorrechte an).
rem Laeuft ohne Konsolenfenster mit Symbol im Infobereich neben der Uhr.
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
where pythonw >nul 2>&1
if errorlevel 1 (
    title NetzMonitor
    python main.py %*
    pause
    exit /b
)
start "" pythonw main.py --hintergrund %*
