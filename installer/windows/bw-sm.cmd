@echo off
setlocal
node "%~dp0bin\bw-sm.mjs" %*
exit /b %errorlevel%
