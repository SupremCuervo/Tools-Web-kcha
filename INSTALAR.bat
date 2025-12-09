@echo off
echo ========================================
echo   SENTINELCORE - INSTALACION
echo ========================================
echo.

REM Verificar Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python no encontrado.
    echo Por favor instala Python 3.10 o superior desde python.org
    pause
    exit /b 1
)

echo [OK] Python detectado
python --version
echo.

REM Crear entorno virtual
if not exist venv (
    echo Creando entorno virtual...
    python -m venv venv
    echo [OK] Entorno virtual creado
) else (
    echo [OK] Entorno virtual ya existe
)

echo.
echo Activando entorno virtual...
call venv\Scripts\activate.bat

echo.
echo Instalando dependencias...
pip install --upgrade pip
pip install -r requirements.txt

if errorlevel 1 (
    echo.
    echo [ERROR] Error al instalar dependencias
    pause
    exit /b 1
)

echo.
echo Instalando SentinelCore...
pip install -e .

if errorlevel 1 (
    echo.
    echo [ADVERTENCIA] No se pudo instalar como paquete, pero puedes ejecutarlo directamente
) else (
    echo.
    echo [OK] SentinelCore instalado correctamente
)

echo.
echo ========================================
echo   INSTALACION COMPLETADA
echo ========================================
echo.
echo Para ejecutar la aplicacion:
echo   1. Ejecuta EJECUTAR.bat
echo   2. O ejecuta: sentinelcore-game
echo   3. O ejecuta: python -m src.gui.game_style_window
echo.
pause

