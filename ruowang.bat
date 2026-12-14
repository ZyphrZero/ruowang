@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "WEB_SCRIPT=%~dp0ruowang_ui.py"

set "PY_BIN="
python -c "import sys" >nul 2>nul && set "PY_BIN=python"
if not defined PY_BIN if exist "D:\MSYS2\mingw64\bin\python.exe" set "PY_BIN=D:\MSYS2\mingw64\bin\python.exe"
if not defined PY_BIN py -3 -c "import sys" >nul 2>nul && set "PY_BIN=py -3"

if not defined PY_BIN (
    echo [ERROR] Python 3 not found in PATH.
    pause
    exit /b 1
)

%PY_BIN% "%WEB_SCRIPT%" %*
set "EXIT_CODE=%errorlevel%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [ERROR] Service exited abnormally with code %EXIT_CODE%.
    pause
)
exit /b %EXIT_CODE%
