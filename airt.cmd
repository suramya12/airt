@echo off
rem AIRT launcher for cmd.exe, or PowerShell when its execution policy blocks scripts. Same arguments as airt.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0airt.ps1" %*
exit /b %ERRORLEVEL%
