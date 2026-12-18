@echo off
setlocal
if exist "%~dp0.venv\Scripts\revsolve.exe" (
    "%~dp0.venv\Scripts\revsolve.exe" %*
) else (
    echo RevSolve belum terpasang. Jalankan install.cmd dulu.
    exit /b 1
)
