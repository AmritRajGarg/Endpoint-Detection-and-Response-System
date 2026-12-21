@echo off
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
if exist "..\..\work\python\fastapi\__init__.py" (
    set "PYTHONPATH=%~dp0..\..\work\python"
    py -3 demo.py
    goto done
)
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" demo.py
:done
if not errorlevel 1 exit /b 0
:failed
echo Check Python 3.11 or newer and the installation messages above.
pause
exit /b 1
