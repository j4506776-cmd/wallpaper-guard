@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "HERE=%~dp0"
set "PY="

where py >nul 2>nul && set "PY=py -3"
if not defined PY (
  python -c "import sys" >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo.
  echo   [!] 没有找到可用的 Python 3。
  echo       请安装 Python 3.9 或更高版本： https://www.python.org/downloads/
  echo.
  pause
  exit /b 1
)

if "%~1"=="" (
  %PY% "%HERE%scan.py" --open
) else (
  %PY% "%HERE%scan.py" %*
)
set "CODE=%ERRORLEVEL%"

echo.
if "%CODE%"=="2" echo   [!] 发现恶意 / 木马项目，请查看报告并尽快取消订阅。
if "%CODE%"=="3" echo   [!] 有可疑项目，请核对报告中的证据。
if "%CODE%"=="0" echo   未发现恶意项目。
if "%CODE%"=="1" echo   [!] 扫描出错或被中断，请查看上方提示。
echo.
pause
