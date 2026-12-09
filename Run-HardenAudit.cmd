@echo off
REM Double-click to run ALL checks (HardeningKitty + extended checks).
REM Windows asks for administrator rights. Options can be added from a prompt, e.g.:
REM    Run-HardenAudit.cmd -Pseudonymize
setlocal
net session >nul 2>&1
if %errorlevel% equ 0 goto :run
if "%~1"=="" (
    powershell.exe -NoProfile -Command "Start-Process -FilePath \"%~f0\" -Verb RunAs"
) else (
    powershell.exe -NoProfile -Command "Start-Process -FilePath \"%~f0\" -ArgumentList \"%*\" -Verb RunAs"
)
exit /b
:run
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-HardenAudit.ps1" %*
echo.
pause
