@echo off
chcp 65001 >nul

net session >nul 2>&1
if %errorLevel% neq 0 exit /b

2>nul (
    >>"%~dp0watcher.lock" (
        call :MAIN
    )
)
exit /b

:MAIN
taskkill /f /im pythonw.exe >nul 2>&1
set "HOSTS=C:\Windows\System32\drivers\etc\hosts"
set "Y=yuanshen.com"

set "PYW="
for /f "delims=" %%I in ('where pythonw 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW (
    for /f "delims=" %%I in ('dir /b /s "%LOCALAPPDATA%\Programs\Python\pythonw.exe" "C:\Python*\pythonw.exe" "%ProgramFiles%\Python*\pythonw.exe" 2^>nul') do if not defined PYW set "PYW=%%I"
)
if not defined PYW exit /b

findstr /v "yuanshen.com hoyoverse.com" "%HOSTS%" > "%HOSTS%.tmp"
move /y "%HOSTS%.tmp" "%HOSTS%" >nul
ipconfig /flushdns >nul

:WAIT_START
tasklist /fi "imagename eq launcher.exe" | find /i "launcher.exe" >nul
if %errorLevel% equ 0 goto RUN_BRIDGE
tasklist /fi "imagename eq GenshinImpact.exe" | find /i "GenshinImpact.exe" >nul
if %errorLevel% equ 0 goto RUN_BRIDGE
timeout /t 2 /nobreak >nul
goto WAIT_START

:RUN_BRIDGE
findstr /v "%Y%" "%HOSTS%" > "%HOSTS%.tmp"
>>"%HOSTS%.tmp" echo 127.0.0.1 dispatchosglobal.%Y%
>>"%HOSTS%.tmp" echo 127.0.0.1 %Y%
move /y "%HOSTS%.tmp" "%HOSTS%" >nul
ipconfig /flushdns >nul

"%PYW%" "%~dp0bridge.py"

findstr /v "%Y%" "%HOSTS%" > "%HOSTS%.tmp"
move /y "%HOSTS%.tmp" "%HOSTS%" >nul
ipconfig /flushdns >nul

:WATCH_INGAME
tasklist /fi "imagename eq GenshinImpact.exe" | find /i "GenshinImpact.exe" >nul
if %errorLevel% neq 0 goto CHECK_LAUNCHER

for /f "tokens=2" %%P in ('tasklist /fi "imagename eq GenshinImpact.exe" /nh 2^>nul') do (
    netstat -ano | findstr "SYN_SENT" | findstr "%%P" >nul && goto RUN_BRIDGE
)

timeout /t 2 /nobreak >nul
goto WATCH_INGAME

:CHECK_LAUNCHER
tasklist /fi "imagename eq launcher.exe" | find /i "launcher.exe" >nul
if %errorLevel% neq 0 goto WAIT_START
timeout /t 3 /nobreak >nul
goto WATCH_INGAME
