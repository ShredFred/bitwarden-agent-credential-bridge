@echo off
setlocal
cd /d "%~dp0..\..\.."
echo Starting a loopback simulation with generated credentials.
node --max-old-space-size=96 --max-semi-space-size=4 scripts\run-operational-bridge.mjs
if errorlevel 1 pause
endlocal
