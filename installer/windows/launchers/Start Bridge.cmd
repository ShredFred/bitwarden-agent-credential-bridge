@echo off
setlocal
cd /d "%~dp0..\..\.."
echo Starting a loopback simulation with generated credentials.
node scripts\run-operational-bridge.mjs
if errorlevel 1 pause
endlocal
