@echo off
chcp 65001 >nul
color 0B
title Обновление и проверка прокси для Genshin Impact

echo.
echo ====================================================================
echo         ОБНОВЛЕНИЕ ПРОКСИ ДЛЯ GENSHIN IMPACT
echo ====================================================================
echo.

echo [1/3] Поиск установленного Python...
set "PY="
for /f "delims=" %%I in ('where python 2^>nul') do if not defined PY set "PY=%%I"
if not defined PY (
    for /f "delims=" %%I in ('dir /b /s "%LOCALAPPDATA%\Programs\Python\python.exe" "C:\Python*\python.exe" "%ProgramFiles%\Python*\python.exe" 2^>nul') do if not defined PY set "PY=%%I"
)
if not defined PY (
    color 0C
    echo       [ОШИБКА] Python не найден на компьютере!
    echo.
    echo ====================================================================
    echo                     ОБНОВЛЕНИЕ ПРЕРВАНО С ОШИБКОЙ
    echo ====================================================================
    echo.
    pause
    exit /b
)
echo       [OK] Найден: %PY%
echo.

echo [2/3] Очистка общего сырого кэша...
del /f /q "%~dp0proxies_cache.txt" >nul 2>&1
echo       [OK] Старый список источников удалён (живой кэш сохранён для проверки).
echo.

echo [3/3] Проверка старых прокси и добор свежих серверов...
"%PY%" "%~dp0bridge.py" --update-only
echo.

color 0A
echo ====================================================================
echo                   ОБНОВЛЕНИЕ УСПЕШНО ЗАВЕРШЕНО!
echo ====================================================================
echo.
pause
