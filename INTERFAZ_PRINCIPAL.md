# 🎯 Interfaz Principal de SentinelCore

## 📋 Descripción

Nueva interfaz principal que permite elegir entre análisis SAST (carpeta) o DAST (URL) de forma intuitiva.

## 🚀 Características

### 1. **Selección de Modo de Análisis**
- **📁 Análisis SAST (Carpeta)**: Analiza código fuente estáticamente
- **🌐 Análisis DAST (URL)**: Analiza aplicaciones web dinámicamente

### 2. **Análisis de Carpeta (SAST)**
- Selección de carpeta mediante explorador de archivos
- Nivel de análisis configurable (basic, intermediate, advanced)
- Análisis automático de todos los archivos en la carpeta
- Resultados agrupados por severidad
- Exportación a Excel y JSON

### 3. **Análisis de URL (DAST)**
- Ingreso de URL para analizar
- **🔍 Descubrimiento de Enlaces**: Muestra todos los sub-enlaces encontrados en la página
- Visualización de enlaces descubiertos antes del análisis
- Nivel de análisis configurable
- Análisis completo de la aplicación web
- Resultados detallados

## 📖 Uso

### Ejecutar la Interfaz Principal

```bash
# Opción 1: Desde Python
python -m src.main

# Opción 2: Usando el script batch (Windows)
EJECUTAR_MAIN.bat

# Opción 3: Si está instalado
sentinelcore-main
```

### Flujo de Trabajo

#### Para Análisis SAST:
1. Haz clic en "📁 Analizar Carpeta (SAST)"
2. Selecciona la carpeta a analizar
3. Elige el nivel de análisis (basic/intermediate/advanced)
4. Haz clic en "🚀 Iniciar Análisis SAST"
5. Revisa los resultados
6. Exporta si lo deseas

#### Para Análisis DAST:
1. Haz clic en "🌐 Analizar URL (DAST)"
2. Ingresa la URL (ej: https://ejemplo.com)
3. Haz clic en "🔍 Descubrir Enlaces" para ver todos los sub-enlaces
4. Revisa los enlaces descubiertos
5. Haz clic en "✅ Continuar con Análisis DAST" o "🚀 Iniciar Análisis DAST"
6. Revisa los resultados
7. Exporta si lo deseas

## 🎨 Características de la Interfaz

- **Tema oscuro moderno** con colores vibrantes
- **Interfaz intuitiva** y fácil de usar
- **Procesamiento en segundo plano** (no bloquea la UI)
- **Visualización de enlaces** descubiertos en análisis DAST
- **Estadísticas visuales** de vulnerabilidades
- **Exportación de resultados** a Excel y JSON

## 📊 Resultados

### Visualización de Resultados
- Agrupados por severidad (Critical, High, Medium, Low, Info)
- Estadísticas visuales con colores
- Lista detallada de vulnerabilidades
- Información completa de cada hallazgo:
  - Título
  - Descripción
  - Archivo y línea (SAST)
  - URL (DAST)
  - Severidad
  - Recomendaciones

### Exportación
- **Excel**: Formato profesional con colores y formato
- **JSON**: Formato estructurado para procesamiento posterior

## 🔧 Requisitos

- Python 3.10+
- Tkinter (incluido en Python)
- Dependencias del proyecto (ver requirements.txt)

## 📝 Notas

- El descubrimiento de enlaces en DAST puede tardar según el tamaño del sitio
- El análisis se ejecuta en segundo plano para no bloquear la interfaz
- Los resultados se muestran en tiempo real
- Puedes exportar los resultados en cualquier momento

## 🎯 Ventajas

✅ **Interfaz única** para ambos tipos de análisis
✅ **Descubrimiento automático** de enlaces en DAST
✅ **Fácil de usar** - no requiere conocimientos técnicos avanzados
✅ **Visualización clara** de resultados
✅ **Exportación flexible** a múltiples formatos

