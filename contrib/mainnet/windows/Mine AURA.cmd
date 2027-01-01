@echo off
rem Double-click to mine AURA with the AURA Wallet app on this PC.
title AURA mining
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0aura-mine.ps1" %*
set RC=%ERRORLEVEL%
echo.
if not defined AURA_MINE_NO_PAUSE pause
exit /b %RC%
