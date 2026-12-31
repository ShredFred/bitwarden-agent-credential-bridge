@echo off
setlocal
cd /d "%~dp0..\..\.."
if not exist "node_modules\@bitwarden\sdk-napi\package.json" (
  echo Read the SDK terms before installing. The SDK comes directly from npm.
  choice /C YN /M "Install the pinned SDK now?"
  if errorlevel 2 exit /b 1
  node scripts\installed-sdk.mjs --install
  if errorlevel 1 exit /b 1
)
node scripts\run-sm-wizard.mjs
if errorlevel 1 pause
endlocal
