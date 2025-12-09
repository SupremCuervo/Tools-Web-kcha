@echo off
echo ========================================
echo   SENTINELCORE - EJECUTAR INTERFAZ
echo ========================================
echo.

REM Verificar Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python no encontrado. Por favor instala Python 3.10 o superior.
    pause
    exit /b 1
)

echo [OK] Python detectado
echo.

REM Activar entorno virtual si existe
if exist venv\Scripts\activate.bat (
    echo Activando entorno virtual...
    call venv\Scripts\activate.bat
)

REM Verificar dependencias
echo Verificando dependencias...
python -c "import tkinter" >nul 2>&1
if errorlevel 1 (
    echo [ADVERTENCIA] Tkinter no encontrado. Algunas funciones pueden no funcionar.
)

REM Ejecutar aplicación
echo.
echo Iniciando SentinelCore-Game...
echo.

REM Cambiar al directorio del script
cd /d "%~dp0"

REM Intentar ejecutar como módulo
python -m src.gui.game_style_window

if errorlevel 1 (
    echo.
    echo [ERROR] No se pudo ejecutar como modulo.
    echo Intentando con sentinelcore-game...
    sentinelcore-game
    
    if errorlevel 1 (
        echo.
        echo [ERROR] No se pudo ejecutar la aplicacion.
        echo.
        echo Verifica que:
        echo   1. Python 3.10+ este instalado
        echo   2. Las dependencias esten instaladas: pip install -r requirements.txt
        echo   3. El paquete este instalado: pip install -e .
        echo.
    )
)

pause

