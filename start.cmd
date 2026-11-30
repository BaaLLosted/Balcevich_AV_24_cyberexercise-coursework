@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "COURSE_PYTHON=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%COURSE_PYTHON%" (
  "%COURSE_PYTHON%" app.py %*
) else (
  py -3 app.py %*
)
echo.
pause
