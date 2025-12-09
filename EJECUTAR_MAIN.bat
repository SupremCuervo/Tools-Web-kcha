@echo off
chcp 65001 >nul
echo ========================================
echo   SENTINELCORE - INTERFAZ PRINCIPAL
echo ========================================
echo.

REM Cambiar al directorio del script
cd /d "%~dp0"

REM Verificar Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python no encontrado. Por favor instala Python 3.10 o superior.
    pause
    exit /b 1
)

echo [OK] Python detectado
python --version
echo.

REM Activar entorno virtual si existe
if exist venv\Scripts\activate.bat (
    echo Activando entorno virtual...
    call venv\Scripts\activate.bat
    echo.
)

REM Ejecutar la interfaz principal
echo Iniciando SentinelCore Main...
echo.

set PYTHONPATH=%CD%
python -m src.main

if errorlevel 1 (
    echo.
    echo [ERROR] No se pudo ejecutar la aplicacion.
    echo.
    echo Soluciones posibles:
    echo   1. Ejecuta INSTALAR.bat primero
    echo   2. Instala dependencias: pip install -r requirements.txt
    echo   3. Instala el paquete: pip install -e .
    echo.
    pause
    exit /b 1
)

pause

