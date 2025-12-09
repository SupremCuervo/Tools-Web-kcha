# 🚀 Guía de Instalación y Ejecución de SentinelCore

## 📋 Requisitos Previos

- **Python 3.10 o superior** (recomendado 3.11+)
- **pip** (gestor de paquetes de Python)
- **Windows 10/11** (o Linux/Mac)

## 🔧 Instalación Paso a Paso

### Opción 1: Instalación desde el código fuente (Recomendada)

1. **Abre una terminal (PowerShell o CMD) en el directorio del proyecto**

```powershell
cd C:\Users\User\Downloads\Far
```

2. **Crea un entorno virtual (opcional pero recomendado)**

```powershell
# Crear entorno virtual
python -m venv venv

# Activar entorno virtual (Windows)
venv\Scripts\activate

# En Linux/Mac:
# source venv/bin/activate
```

3. **Instala las dependencias**

```powershell
pip install -r requirements.txt
```

4. **Instala el paquete en modo desarrollo**

```powershell
pip install -e .
```

### Opción 2: Instalación directa sin setup.py

Si prefieres ejecutar directamente sin instalar:

```powershell
# Solo instala dependencias
pip install -r requirements.txt

# Ejecuta directamente con Python
python -m src.gui.game_style_window
```

## 🎮 Ejecutar SentinelCore-Game

### Método 1: Comando directo (después de instalar)

```powershell
sentinelcore-game
```

### Método 2: Ejecutar como módulo Python

```powershell
python -m src.gui.game_style_window
```

### Método 3: Ejecutar el archivo directamente

```powershell
python src\gui\game_style_window.py
```

## 🛠️ Solución de Problemas

### Error: "sentinelcore-game no se reconoce como comando"

**Solución:**
```powershell
# Verifica que Python esté en el PATH
python --version

# Reinstala el paquete
pip install -e . --force-reinstall

# O ejecuta directamente:
python -m src.gui.game_style_window
```

### Error: "No module named 'tkinter'"

**Solución en Windows:**
- Tkinter viene incluido con Python en Windows
- Si falta, reinstala Python y marca la opción "tcl/tk and IDLE"

**Solución en Linux:**
```bash
# Ubuntu/Debian
sudo apt-get install python3-tk

# Fedora
sudo dnf install python3-tkinter
```

### Error: "ModuleNotFoundError"

**Solución:**
```powershell
# Asegúrate de estar en el directorio correcto
cd C:\Users\User\Downloads\Far

# Instala todas las dependencias
pip install -r requirements.txt

# Verifica que estén instaladas
pip list
```

### Error: Dependencias faltantes

**Solución:**
```powershell
# Instala todas las dependencias manualmente
pip install requests==2.31.0
pip install beautifulsoup4==4.12.2
pip install openpyxl==3.1.2
pip install sqlalchemy==2.0.23
pip install rich==13.7.0
pip install pyyaml==6.0.1
pip install GitPython==3.1.40
pip install sqlparse==0.4.4
pip install httpx==0.25.2
```

## 📦 Crear Ejecutable (Opcional)

Si quieres crear un ejecutable .exe para Windows:

1. **Instala PyInstaller**
```powershell
pip install pyinstaller
```

2. **Crea el ejecutable**
```powershell
pyinstaller --onefile --windowed --name="SentinelCore-Game" src/gui/game_style_window.py
```

3. **El ejecutable estará en:**
```
dist\SentinelCore-Game.exe
```

## ✅ Verificación de Instalación

Para verificar que todo está correcto:

```powershell
# Verifica Python
python --version

# Verifica que el módulo se puede importar
python -c "from src.gui.game_style_window import GameStyleWindow; print('✅ OK')"

# Ejecuta la aplicación
python -m src.gui.game_style_window
```

## 🎯 Uso Rápido

Una vez ejecutado `sentinelcore-game`:

1. **Selecciona el directorio o URL** a analizar
2. **Elige el nivel de análisis** (Básico, Intermedio, Avanzado)
3. **Haz clic en "🚀 INICIAR ESCANEO"**
4. **Revisa los resultados** y el score de seguridad
5. **Haz doble clic** en cualquier hallazgo para ver detalles completos

## 📝 Notas Importantes

- La primera ejecución puede tardar un poco mientras se inicializa
- Asegúrate de tener permisos de lectura en el directorio a analizar
- Para análisis de aplicaciones web (DAST), necesitas una URL válida (http:// o https://)

## 🔗 Comandos Alternativos

```powershell
# Interfaz estándar
sentinelcore-gui

# Línea de comandos
sentinelcore /ruta/proyecto --level intermediate

# Ayuda
sentinelcore --help
```

