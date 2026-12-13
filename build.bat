@echo off
REM ===========================================================================
REM  Huawei ONT Inspector Pro - Windows x64 build script
REM
REM  Produces dist\Huawei_ONT_Inspector_Pro.exe using PyInstaller.
REM  Order matters: tests run BEFORE the build so a broken tree never ships.
REM ===========================================================================
setlocal EnableDelayedExpansion
set PYTHONUTF8=1
set APP_NAME=Huawei_ONT_Inspector_Pro

echo.
echo [1/6] Checking Python 3.12
where py >nul 2>&1
if errorlevel 1 (
    echo FAILED: the Python launcher 'py' was not found on PATH.
    exit /b 1
)
py -3.12 --version
if errorlevel 1 (
    echo FAILED: Python 3.12 is not installed.
    exit /b 1
)

echo.
echo [2/6] Creating a clean virtual environment
if exist .venv rmdir /s /q .venv
py -3.12 -m venv .venv
if errorlevel 1 exit /b 1
call .venv\Scripts\activate.bat

echo.
echo [3/6] Installing dependencies
python -m pip install --upgrade pip --quiet
python -m pip install --quiet -r requirements.txt
python -m pip install --quiet pyinstaller
if errorlevel 1 (
    echo FAILED: dependency installation failed.
    exit /b 1
)

echo.
echo [4/6] Compiling sources
python -m compileall -q app
if errorlevel 1 (
    echo FAILED: a source file does not compile.
    exit /b 1
)

echo.
echo [5/6] Running the test suite
set QT_QPA_PLATFORM=offscreen
python -m pytest tests -q
if errorlevel 1 (
    echo FAILED: the test suite did not pass. Refusing to build.
    exit /b 1
)

echo.
echo [6/6] Building the executable
if not exist assets mkdir assets
python tools\make_icon.py
if errorlevel 1 (
    echo WARNING: icon generation failed; building without an icon.
)

pyinstaller ^
  --noconfirm ^
  --clean ^
  --onefile ^
  --windowed ^
  --name %APP_NAME% ^
  --icon assets\app.ico ^
  --version-file build\version_info.txt ^
  --collect-submodules app ^
  --hidden-import keyring.backends.Windows ^
  --hidden-import argon2 ^
  launcher.py
if errorlevel 1 (
    echo FAILED: PyInstaller returned an error.
    exit /b 1
)

if not exist dist\%APP_NAME%.exe (
    echo FAILED: dist\%APP_NAME%.exe was not produced.
    exit /b 1
)

echo.
echo Build succeeded: dist\%APP_NAME%.exe
for %%F in (dist\%APP_NAME%.exe) do echo Size: %%~zF bytes
exit /b 0
