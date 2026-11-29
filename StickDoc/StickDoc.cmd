@echo off
setlocal
title StickDoc
rem pushd also works on network paths (maps a temporary drive letter)
pushd "%~dp0"

rem Arguments are passed on to the script (e.g. "StickDoc.cmd 12345" = RMA number).
rem The elevated copy gets them behind --elevated, which is removed again here.
set "SD_SELF=%~f0"
set "SD_ARGS=%*"
if /i "%~1"=="--elevated" goto strip
fltmc >nul 2>&1
if not errorlevel 1 goto run

echo Asking for administrator rights...
rem Path and arguments go through environment variables, so an apostrophe in the
rem folder name (D:\Tom's Werkstatt\...) cannot break the PowerShell command.
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $a = ('--elevated ' + $env:SD_ARGS).Trim(); Start-Process -FilePath $env:SD_SELF -ArgumentList $a -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
if errorlevel 1 (
  echo.
  echo No administrator rights. Running a limited check instead.
  echo.
  goto run
)
popd
exit /b

:strip
set "SD_ARGS=%SD_ARGS:~11%"

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\StickDoc.ps1" %SD_ARGS%
echo.
pause
popd
