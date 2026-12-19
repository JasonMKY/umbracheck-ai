@echo off
setlocal
set "PYTHONUTF8=1"
set "UV_BIN="
for %%F in (uv.exe) do set "UV_BIN=%%~$PATH:F"
if not defined UV_BIN (
  echo Install uv first. In PowerShell, run
  echo   winget install --id=astral-sh.uv -e
  echo Then reopen this launcher. For help see https://docs.astral.sh/uv/
  pause
  exit /b 1
)
pushd "%~dp0" || exit /b 1
"%UV_BIN%" run --frozen --no-dev --python 3.12 umbracheck-ai start
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" pause
exit /b %RESULT%
