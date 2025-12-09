@echo off
chcp 65001 >nul
echo ========================================
echo   SENTINELCORE - EJECUTAR INTERFAZ GAME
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

REM Verificar que el módulo existe
if not exist "src\gui\game_style_window.py" (
    echo [ERROR] No se encuentra el archivo game_style_window.py
    echo Asegurate de estar en el directorio correcto del proyecto.
    pause
    exit /b 1
)

REM Verificar dependencias básicas
echo Verificando dependencias...
python -c "import tkinter" >nul 2>&1
if errorlevel 1 (
    echo [ADVERTENCIA] Tkinter no encontrado. Algunas funciones pueden no funcionar.
    echo.
)

REM Intentar ejecutar como módulo instalado
echo Intentando ejecutar como módulo instalado...
python -c "import sys; sys.path.insert(0, '.'); from src.gui.game_style_window import main; main()" 2>nul

if errorlevel 1 (
    echo.
    echo Intentando método alternativo...
    echo.
    
    REM Ejecutar como módulo Python
    set PYTHONPATH=%CD%
    python -m src.gui.game_style_window
    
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
)

pause

