@echo off
REM Windows service wrapper using NSSM (https://nssm.cc).
REM Run as Administrator from the repository root.
REM
REM   deploy\install-windows-service.cmd
REM
REM Adjust the paths below if you installed elsewhere.

setlocal

set SERVICE_NAME=pcloud-backup
set "APP_DIR=%~dp0.."
for %%I in ("%APP_DIR%") do set "APP_DIR=%%~fI"
set NODE_EXE=node
set ENV_FILE=%APP_DIR%\.env

where nssm >nul 2>nul
if errorlevel 1 (
  echo [error] nssm.exe not found in PATH. Download it from https://nssm.cc/download
  exit /b 1
)

if not exist "%ENV_FILE%" (
  echo [error] Missing %ENV_FILE%. Copy .env.example to .env and fill it in.
  exit /b 1
)

echo Installing service %SERVICE_NAME% ...
REM The log directory must exist before NSSM tries to open the files in it.
if not exist "%APP_DIR%\logs" mkdir "%APP_DIR%\logs"

nssm install %SERVICE_NAME% "%NODE_EXE%" "%APP_DIR%\bin\pcloud-backup.js" serve
nssm set %SERVICE_NAME% AppDirectory "%APP_DIR%"
nssm set %SERVICE_NAME% AppStdout "%APP_DIR%\logs\service.out.log"
nssm set %SERVICE_NAME% AppStderr "%APP_DIR%\logs\service.err.log"
nssm set %SERVICE_NAME% AppRotateFiles 1
nssm set %SERVICE_NAME% AppRotateBytes 10485760
nssm set %SERVICE_NAME% Start SERVICE_AUTO_START
REM Restart on any exit, and do not give up if it crashes repeatedly: a bridge
REM that stays down means every scheduled backup fails until someone notices.
nssm set %SERVICE_NAME% AppExit Default Restart
nssm set %SERVICE_NAME% AppRestartDelay 5000
nssm set %SERVICE_NAME% AppThrottle 5000
REM Give the bridge time to drain in-flight transfers on stop (it waits up to
REM 120 s), instead of NSSM terminating it after its default ~1.5 s.
nssm set %SERVICE_NAME% AppStopMethodConsole 125000

REM The CLI reads %APP_DIR%\.env itself (the service's working directory is
REM AppDirectory). Do not copy .env values into the registry: NSSM's
REM AppEnvironmentExtra replaces the whole block on each set, so a per-line
REM loop silently kept only the last variable - and stored the secrets in
REM HKLM where local users can read them.

echo Starting service ...
nssm start %SERVICE_NAME%

echo.
echo Done. Manage with:
echo   nssm status  %SERVICE_NAME%
echo   nssm restart %SERVICE_NAME%
echo   nssm remove  %SERVICE_NAME% confirm
