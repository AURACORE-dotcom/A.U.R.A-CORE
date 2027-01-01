@echo off
rem Double-click to mine AURA with the AURA Wallet app on this PC.
title AURA mining
if not exist "%~dp0aura-mine.ps1" (
  echo Please unzip the folder first: right-click the zip file and choose Extract All,
  echo then double-click "Mine AURA" in the unzipped folder.
  echo.
  if not defined AURA_MINE_NO_PAUSE pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0aura-mine.ps1" %*
set RC=%ERRORLEVEL%
echo.
if not defined AURA_MINE_NO_PAUSE pause
exit /b %RC%
