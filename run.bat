@echo off
:: Boundary Daemon - start the daemon and its dashboard from a source checkout.
::
::   run.bat [mode] [--yes]
::
::   mode    open (default), restricted, trusted, airgap, coldroom or lockdown
::   --yes   install missing Python packages without asking
::
:: This finds Python and hands over to scripts\launcher.py, which installs the
:: packages the daemon needs, starts it, opens the dashboard, and stops the
:: daemon again when the dashboard closes.
::
:: It runs as the current user on purpose: on Windows the daemon monitors and
:: logs, which needs no Administrator rights.

setlocal
cd /d "%~dp0"

:: "python" first, then the py launcher: the python.org installer leaves
:: "python" off PATH by default, where the name only reaches the Microsoft
:: Store placeholder, which fails this check like a missing Python does.
set "PY="
python -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1
if not errorlevel 1 set "PY=python"
if defined PY goto :HAVE_PYTHON
py -3 -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if defined PY goto :HAVE_PYTHON

echo ERROR: Python 3.9 or newer was not found.
echo Install it from https://www.python.org/downloads/ and run this again.
pause
exit /b 1

:HAVE_PYTHON
%PY% scripts\launcher.py %*
set "RC=%errorlevel%"

:: Keep the window open after a failure so the message can be read when this
:: was started by double-clicking.
if not "%RC%"=="0" pause
exit /b %RC%
