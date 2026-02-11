@echo off
title DevPulse v0.1.0 - Developer Diagnostics Demo
color 0F
set DEVPULSE=g:\DEVPULSE-LAZYFROG-V1.0.0\target\release\devpulse.exe

echo ============================================================
echo   DEVPULSE v0.1.0 - Developer Diagnostics CLI
echo   "Take the pulse of your dev environment"
echo   LazyFrog / kindware.dev / github.com/Brutus1066
echo ============================================================
echo.

echo [1/7] devpulse --help
echo --------------------------------------------------------
%DEVPULSE% --help
echo.
echo --------------------------------------------------------
echo Press any key to continue to DOCTOR check...
pause >nul
echo.

echo [2/7] devpulse doctor
echo --------------------------------------------------------
%DEVPULSE% doctor
echo.
echo --------------------------------------------------------
echo Press any key to continue to ENV analysis...
pause >nul
echo.

echo [3/7] devpulse env
echo --------------------------------------------------------
%DEVPULSE% env
echo.
echo --------------------------------------------------------
echo Press any key to continue to PORTS scan...
pause >nul
echo.

echo [4/7] devpulse ports
echo --------------------------------------------------------
%DEVPULSE% ports
echo.
echo --------------------------------------------------------
echo Press any key to continue to PORT RANGE scan...
pause >nul
echo.

echo [5/7] devpulse ports --scan-range 8000-8100
echo --------------------------------------------------------
%DEVPULSE% ports --scan-range 8000-8100
echo.
echo --------------------------------------------------------
echo Press any key to continue to CONFIG CONVERT...
pause >nul
echo.

echo [6/7] devpulse convert Cargo.toml --to json
echo --------------------------------------------------------
%DEVPULSE% convert Cargo.toml --to json
echo.
echo --------------------------------------------------------
echo Press any key to continue to HTTP timing...
pause >nul
echo.

echo [7/7] devpulse http https://httpbin.org/get
echo --------------------------------------------------------
%DEVPULSE% http https://httpbin.org/get
echo.
echo --------------------------------------------------------
echo.


echo ============================================================
echo   DEMO COMPLETE - All 7 subcommands demonstrated!
echo ============================================================
echo.
echo Press any key to close this window...
pause >nul
