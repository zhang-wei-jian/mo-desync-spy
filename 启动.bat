@echo off
chcp 936 >nul
cd /d "%~dp0"
set "PYTHONIOENCODING=gbk"
title 不同步抓人器

rem 优先用打包好的 EXE
if exist "dist\desync_spy.exe" goto runexe

set "PY=C:\Users\34937\AppData\Local\Programs\Python\Python313\python.exe"
if exist "%PY%" goto runpy
set "PY=py"
where py >nul 2>&1
if not errorlevel 1 goto runpy
set "PY=python"

:runpy
"%PY%" desync_spy.py --auto
goto done

:runexe
"dist\desync_spy.exe" --auto

:done
echo.
echo 已经停了，按任意键关掉窗口。
pause >nul
