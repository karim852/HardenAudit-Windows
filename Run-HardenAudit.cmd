@echo off
REM Double-click to run ALL checks (HardeningKitty + extended checks).
REM Windows asks for administrator rights. Options can be added from a prompt, e.g.:
REM    Run-HardenAudit.cmd -Pseudonymize -OutputPath "D:\My audits"
setlocal
net session >nul 2>&1
if %errorlevel% equ 0 goto :run
REM The path and the options go through variables, so spaces and quotes survive the elevation.
set "HA_SELF=%~f0"
set HA_ARGS=%*
powershell.exe -NoProfile -Command "$q = [string][char]34; Start-Process -FilePath ($env:SystemRoot + '\System32\cmd.exe') -ArgumentList ('/d /c ' + $q + $q + $env:HA_SELF + $q + ' ' + $env:HA_ARGS + $q) -Verb RunAs"
exit /b
:run
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-HardenAudit.ps1" %*
echo.
pause
