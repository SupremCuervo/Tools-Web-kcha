# SentinelCore - Motor de Análisis de Seguridad Propio

## 🎯 Descripción

SentinelCore es una aplicación minimalista y funcional que implementa desde cero las funcionalidades principales de **SonarQube** (análisis estático) y **OWASP ZAP** (análisis dinámico) sin depender de aplicaciones externas. Diseñada con una interfaz estilo hacker/terminal para análisis de seguridad profesional.

## ✨ Características Principales

### 🔍 Análisis SAST (Static Application Security Testing)
- **Multi-lenguaje**: Soporta Python, JavaScript/TypeScript, Java, C/C++, Go, PHP, Ruby, C#
- **3 Niveles de análisis**: Básico, Intermedio y Avanzado
- **50+ tipos de vulnerabilidades detectadas**:
  - **Básico**: Hardcoded Secrets, SQL Injection, Input Validation, Weak Passwords, Error Handling
  - **Intermedio**: XSS, SSRF, Path Traversal, Command Injection, XXE, CSRF, Data Flow, Dependencies, Insecure Random, Weak Hashing
  - **Avanzado**: Race Conditions, Weak Cryptography, Session Management, LDAP Injection, XPath Injection, Template Injection, Open Redirect, Mass Assignment, Insecure Deserialization, File Upload, Sensitive Logging, Business Logic, Complex Vulnerabilities, Time-based Attacks, Memory Issues

### 🌐 Análisis DAST (Dynamic Application Security Testing)
- **Análisis de aplicaciones web en ejecución**
- **Bypass de 403/401**: Técnicas avanzadas para evadir restricciones
- **50+ tipos de vulnerabilidades detectadas**:
  - **Básico**: Security Headers, Information Disclosure, 403 Bypass, Server Information, Directory Listing
  - **Intermedio**: SQL Injection, XSS, SSRF, Path Traversal, CSRF, IDOR, JWT, CORS, REST API, Rate Limiting, HTTP Methods, Authentication Bypass
  - **Avanzado**: Fuzzing, Authorization, Timing Attacks, Clickjacking, NoSQL Injection, Weak Cryptography, XXE, Open Redirect, File Upload, API Security, Subdomain Enumeration, Technology Stack

### 🚀 Análisis Avanzado de Links y Tecnologías

**Interfaz Interactiva con Botones**

Al descubrir links en una URL, la interfaz muestra una sección **[ADVANCED ANALYSIS OPTIONS]** con 10 botones interactivos que permiten ejecutar análisis específicos:

- 🔍 **SUBDOMAINS** - Enumera subdominios relacionados
- 🔬 **TECH FINGERPRINT** - Identifica versiones exactas de tecnologías
- 🌐 **API DISCOVERY** - Encuentra endpoints de API no documentados
- 💾 **BACKUP FILES** - Busca archivos de backup (.bak, .old, etc.)
- ⚙️ **CONFIG FILES** - Busca archivos de configuración expuestos
- 📄 **SOURCE CODE** - Busca código fuente expuesto
- ❌ **ERROR PAGES** - Analiza páginas de error para información
- 🤖 **ROBOTS.TXT** - Analiza robots.txt para paths ocultos
- 🗺️ **SITEMAP** - Analiza sitemaps para estructura
- 📜 **JAVASCRIPT** - Extrae endpoints de archivos JS

**Cómo usar los botones:**
1. Ingresa una URL en modo DAST
2. Haz clic en "🔍 DISCOVER LINKS"
3. Espera a que se descubran los links
4. Verás la sección de botones de análisis avanzado
5. Haz clic en cualquier botón para ejecutar ese análisis específico
6. Los resultados se mostrarán formateados con colores (crítico, warning, highlight)
7. Usa "← BACK TO LINKS" para volver a la vista de links

#### 1. **Subdomain Enumeration**
- Enumera 50+ subdominios comunes (admin, api, dev, test, staging, etc.)
- Verifica existencia y estado HTTP
- Identifica servidores en cada subdominio

#### 2. **Technology Fingerprinting**
- Detecta versiones exactas de:
  - Servidores web: Apache, Nginx, IIS
  - Lenguajes: PHP, Node.js, .NET, Java
  - Frameworks: WordPress, Django, React, jQuery
  - Bases de datos: MySQL, PostgreSQL, MongoDB

#### 3. **API Discovery**
- Busca endpoints en JavaScript
- Analiza comentarios HTML
- Prueba endpoints comunes (/api, /v1, /rest, /graphql)
- Identifica patrones de URLs de API

#### 4. **Backup Files Detection**
- Busca archivos .bak, .old, .backup, .swp, etc.
- Prueba nombres comunes de backup
- Verifica accesibilidad y tamaño

#### 5. **Configuration Files Detection**
- Busca .env, config.php, wp-config.php, database.yml, etc.
- Verifica acceso directo a archivos de configuración
- Muestra preview del contenido (si está expuesto)

#### 6. **Source Code Exposure**
- Detecta repositorios .git expuestos
- Busca archivos de código fuente (package.json, composer.json, etc.)
- Identifica archivos de control de versiones

#### 7. **Error Pages Analysis**
- Analiza páginas 404, 500, etc.
- Extrae información de stack traces
- Identifica paths de archivos en errores
- Detecta versiones en mensajes de error

#### 8. **Robots.txt Analysis**
- Parsea robots.txt completamente
- Extrae paths bloqueados (potencialmente sensibles)
- Identifica sitemaps
- Lista user-agents definidos

#### 9. **Sitemap Analysis**
- Busca sitemaps (XML, TXT, HTML)
- Extrae todas las URLs del sitemap
- Analiza estructura de paths
- Sigue sitemap indexes anidados

#### 10. **JavaScript Analysis**
- Analiza archivos JS externos
- Extrae endpoints de JavaScript inline
- Identifica llamadas fetch, axios, ajax
- Encuentra URLs y endpoints ocultos

## 🎮 Interfaz de Usuario

### Características de la Interfaz
- **Estilo Hacker/Terminal**: Colores verdes y cyan sobre fondo negro
- **Menú Principal**: Navegación intuitiva entre SAST y DAST
- **Selección de Vulnerabilidades**: Menú con checkboxes para elegir qué analizar
- **Barra de Progreso**: Feedback visual durante análisis
- **Resultados Detallados**: Panel scrollable con hallazgos formateados
- **Exportación**: Resultados a TXT, JSON y Excel
- **Score de Seguridad**: Sistema gamificado de puntuación

### Navegación
- **Menú Principal** → Selecciona SAST o DAST
- **Botón "← BACK TO MENU"** → Regresa al menú principal
- **Botón "▶️ PLAY"** → Inicia el análisis
- **"✅ SELECCIONAR TODO"** → Selecciona todas las vulnerabilidades
- **"📖 VER DOCUMENTACIÓN"** → Muestra información detallada de vulnerabilidades

### Botones de Análisis Avanzado (Modo DAST)

Cuando descubres links de una URL, aparecen 10 botones interactivos para análisis específicos:

#### 🔍 SUBDOMAINS
- **Función**: Enumera subdominios relacionados
- **Muestra**: Lista de subdominios encontrados con status HTTP y servidor
- **Útil para**: Identificar superficie de ataque ampliada

#### 🔬 TECH FINGERPRINT
- **Función**: Identifica versiones exactas de tecnologías
- **Muestra**: Versiones detectadas (Apache, PHP, WordPress, etc.) con recomendación de buscar CVEs
- **Útil para**: Buscar vulnerabilidades específicas de versiones

#### 🌐 API DISCOVERY
- **Función**: Encuentra endpoints de API no documentados
- **Muestra**: Lista de endpoints encontrados con fuente (JavaScript, comentarios HTML, etc.)
- **Útil para**: Descubrir APIs ocultas o no documentadas

#### 💾 BACKUP FILES
- **Función**: Busca archivos de backup (.bak, .old, .backup, etc.)
- **Muestra**: Archivos encontrados marcados como ⚠️ CRÍTICO si son accesibles
- **Útil para**: Encontrar información sensible en backups expuestos

#### ⚙️ CONFIG FILES
- **Función**: Busca archivos de configuración expuestos
- **Muestra**: Archivos encontrados (.env, config.php, etc.) con preview si están accesibles
- **Útil para**: Encontrar credenciales y configuraciones expuestas

#### 📄 SOURCE CODE
- **Función**: Busca código fuente expuesto
- **Muestra**: Repositorios .git, archivos de código fuente, etc. marcados como ⚠️ CRÍTICO
- **Útil para**: Encontrar código fuente que revele lógica de negocio

#### ❌ ERROR PAGES
- **Función**: Analiza páginas de error para información
- **Muestra**: Información revelada en errores (stack traces, paths, versiones)
- **Útil para**: Extraer información útil de mensajes de error

#### 🤖 ROBOTS.TXT
- **Función**: Analiza robots.txt para paths ocultos
- **Muestra**: Paths bloqueados (potencialmente sensibles) y sitemaps encontrados
- **Útil para**: Encontrar recursos que se intentan ocultar

#### 🗺️ SITEMAP
- **Función**: Analiza sitemaps para estructura
- **Muestra**: URLs descubiertas y estructura de paths del sitio
- **Útil para**: Mapear la estructura completa del sitio

#### 📜 JAVASCRIPT
- **Función**: Extrae endpoints de archivos JS
- **Muestra**: Endpoints encontrados en JavaScript (fetch, axios, ajax, etc.)
- **Útil para**: Descubrir endpoints ocultos en código JavaScript

**Características de los Resultados:**
- ✅ Formato con colores (crítico en rojo, warning en amarillo, highlight en verde)
- ✅ Información detallada y estructurada
- ✅ Botón "← BACK TO LINKS" para volver a la vista de links
- ✅ Barra de progreso durante el análisis
- ✅ Ejecución en threads separados (no bloquea la interfaz)

## 📋 Vulnerabilidades Detectadas

### SAST - Análisis Estático

#### Nivel Básico
- **Hardcoded Secrets**: Detecta contraseñas, API keys y secretos hardcodeados
  - Problema: Credenciales en código fuente
  - Impacto: Acceso no autorizado, compromiso de cuentas

- **SQL Injection**: Detecta vulnerabilidades de inyección SQL
  - Problema: Concatenación de strings en queries
  - Impacto: Acceso a base de datos, robo de información

- **Input Validation**: Detecta falta de validación de inputs
  - Problema: Inputs sin sanitizar o validar
  - Impacto: Múltiples vulnerabilidades (XSS, injection, etc.)

- **Weak Passwords**: Detecta validación débil de contraseñas
  - Problema: Sin requisitos de complejidad
  - Impacto: Contraseñas fáciles de adivinar

- **Error Handling**: Detecta manejo de errores inseguro
  - Problema: Errores exponen información sensible
  - Impacto: Information disclosure

#### Nivel Intermedio
- **XSS**: Cross-Site Scripting - Detecta XSS reflejado y almacenado
- **SSRF**: Server-Side Request Forgery - Detecta requests no autorizados
- **Path Traversal**: Detecta acceso a archivos fuera del directorio
- **Command Injection**: Detecta ejecución de comandos insegura
- **XXE**: XML External Entity - Detecta vulnerabilidades XXE
- **CSRF**: Cross-Site Request Forgery - Detecta falta de tokens CSRF
- **Data Flow**: Análisis de flujo de datos
- **Dependencies**: Detecta dependencias vulnerables
- **Insecure Random**: Detecta uso de random no criptográfico
- **Weak Hashing**: Detecta algoritmos de hash débiles

#### Nivel Avanzado
- **Race Conditions**: Detecta condiciones de carrera
- **Weak Cryptography**: Detecta criptografía débil (MD5, SHA1, etc)
- **Session Management**: Detecta problemas de gestión de sesiones
- **LDAP Injection**: Detecta inyección LDAP
- **XPath Injection**: Detecta inyección XPath
- **Template Injection**: Server-Side Template Injection (SSTI)
- **Open Redirect**: Detecta redirecciones abiertas
- **Mass Assignment**: Detecta asignación masiva sin protección
- **Insecure Deserialization**: Detecta deserialización insegura
- **File Upload**: Detecta problemas en subida de archivos
- **Sensitive Logging**: Detecta logging de información sensible
- **Business Logic**: Detecta vulnerabilidades de lógica de negocio
- **Complex Vulnerabilities**: Vulnerabilidades complejas
- **Time-based Attacks**: Detecta vulnerabilidades de timing
- **Memory Issues**: Detecta problemas de memoria

### DAST - Análisis Dinámico

#### Nivel Básico
- **Security Headers**: Analiza headers de seguridad faltantes
- **Information Disclosure**: Detecta exposición de información sensible
- **403 Bypass**: Intenta bypass de errores 403
- **Server Information**: Detecta información del servidor expuesta
- **Directory Listing**: Verifica si hay listado de directorios habilitado

#### Nivel Intermedio
- **SQL Injection**: Pruebas de inyección SQL
- **XSS**: Pruebas de Cross-Site Scripting
- **SSRF**: Pruebas de Server-Side Request Forgery
- **Path Traversal**: Pruebas de directory traversal
- **CSRF**: Verifica protección CSRF
- **IDOR**: Insecure Direct Object References
- **JWT**: Vulnerabilidades en tokens JWT
- **CORS**: Configuraciones CORS inseguras
- **REST API**: Análisis de APIs REST
- **Rate Limiting**: Verifica rate limiting
- **HTTP Methods**: Verifica métodos HTTP permitidos
- **Authentication Bypass**: Prueba bypass de autenticación

#### Nivel Avanzado
- **Fuzzing**: Fuzzing avanzado de parámetros
- **Authorization**: Pruebas de autorización
- **Timing Attacks**: Ataques de timing
- **Clickjacking**: Falta de protección X-Frame-Options
- **NoSQL Injection**: Inyección NoSQL
- **Weak Cryptography**: Protocolos y cifrados débiles
- **XXE**: XML External Entity injection
- **Open Redirect**: Redirecciones abiertas
- **File Upload**: Vulnerabilidades en subida de archivos
- **API Security**: Análisis profundo de seguridad de APIs
- **Subdomain Enumeration**: Enumera subdominios
- **Technology Stack**: Identifica tecnologías usadas

## 🛠️ Instalación

### Requisitos
- Python 3.10 o superior
- Windows, Linux o macOS

### Instalación Rápida

#### Windows
```batch
# Ejecutar el script de instalación
INSTALAR.bat
```

#### Linux/macOS
```bash
# Crear entorno virtual
python3 -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate

# Instalar dependencias
pip install -r requirements.txt

# Instalar el paquete
pip install -e .
```

## 🚀 Uso

### Interfaz Gráfica (Recomendado)

#### Windows
```batch
# Ejecutar la interfaz principal
EJECUTAR_MAIN.bat
```

#### Linux/macOS
```bash
# Activar entorno virtual
source venv/bin/activate

# Ejecutar interfaz
sentinelcore-main
# O directamente:
python -m src.main
```

### Línea de Comandos

#### SAST - Análisis de Código
```bash
# Análisis básico
python -m src.cli.main sast /ruta/al/codigo --level basic

# Análisis avanzado
python -m src.cli.main sast /ruta/al/codigo --level advanced
```

#### DAST - Análisis Web
```bash
# Análisis básico
python -m src.cli.main dast https://ejemplo.com --level basic

# Análisis avanzado con bypass 403
python -m src.cli.main dast https://ejemplo.com --level advanced
```

## 📊 Exportación de Resultados

Los resultados pueden exportarse en múltiples formatos:

- **TXT**: Formato de texto plano
- **JSON**: Formato estructurado para procesamiento
- **Excel**: Hoja de cálculo con formato profesional
- **HTML**: Reporte visual (próximamente)

## 🔧 Configuración

### Niveles de Análisis

- **basic**: Detecta vulnerabilidades comunes y críticas
- **intermediate**: Incluye análisis de flujo de datos y dependencias
- **advanced**: Análisis completo con todas las técnicas avanzadas

### Selección de Vulnerabilidades

En la interfaz gráfica puedes:
- Seleccionar vulnerabilidades específicas
- Usar "✅ SELECCIONAR TODO" para todas
- Ver documentación de cada vulnerabilidad

## 🎯 Casos de Uso

### Para Desarrolladores
- Detectar vulnerabilidades antes de producción
- Validar código en CI/CD
- Revisar dependencias vulnerables

### Para Pentesters
- Análisis rápido de aplicaciones web
- Identificación de tecnologías y versiones
- Descubrimiento de endpoints y archivos sensibles
- Bypass de restricciones 403/401

### Para Equipos de Seguridad
- Auditorías de seguridad regulares
- Reportes detallados de vulnerabilidades
- Priorización de hallazgos por severidad

## 📝 Ejemplos de Hallazgos

### Información Mostrada en Análisis de Links

Al analizar una URL, SentinelCore muestra:

1. **Subdominios encontrados** (con status HTTP)
2. **Endpoints de API descubiertos**
3. **Archivos de backup encontrados** ⚠️ CRÍTICO
4. **Archivos de configuración expuestos** ⚠️ CRÍTICO
5. **Código fuente expuesto** ⚠️ CRÍTICO
6. **Paths de robots.txt** (potencialmente sensibles)
7. **URLs de sitemap** (estructura del sitio)
8. **Endpoints encontrados en JavaScript**
9. **Versiones exactas detectadas** (para buscar CVEs)
10. **Recomendaciones específicas para hackers**

### Ejemplo de Recomendaciones Generadas

- "Se encontraron X subdominios - Analizar cada uno por separado"
- "⚠️ CRÍTICO: Se encontraron X archivos de backup - Pueden contener información sensible"
- "⚠️ CRÍTICO: Se encontraron X archivos de configuración expuestos - Revisar inmediatamente"
- "robots.txt tiene paths bloqueados - Estos pueden ser sensibles"
- "Versiones detectadas - Buscar CVEs específicos para estas versiones"
- "JavaScript reveló X endpoints - Revisar archivos JS para más endpoints"

## 🔒 Seguridad

- **No modifica archivos**: Solo lectura y análisis
- **Respeto a robots.txt**: Opcional, configurable
- **Rate limiting**: Pausas entre requests para no saturar servidores
- **Timeout configurable**: Evita bloqueos indefinidos

## 📚 Documentación Adicional

- `VULNERABILIDADES_DETECTADAS.md`: Lista completa de vulnerabilidades
- `ERROR_403_EXPLICACION.md`: Explicación del error 403 y técnicas de bypass
- `INTERFAZ_PRINCIPAL.md`: Guía de uso de la interfaz
- `INSTALACION.md`: Instrucciones detalladas de instalación

## 🤝 Contribuir

Las contribuciones son bienvenidas. Por favor:
1. Fork el proyecto
2. Crea una rama para tu feature
3. Commit tus cambios
4. Push a la rama
5. Abre un Pull Request

## 📄 Licencia

Este proyecto está bajo licencia MIT. Ver archivo `LICENSE` para más detalles.

## 🎓 Aprendizaje

SentinelCore incluye descripciones detalladas de cada vulnerabilidad:
- **Qué es**: Explicación técnica
- **Problema**: Qué está mal en el código
- **Impacto**: Qué puede pasar si se explota
- **Ejemplo**: Cómo se explota
- **Solución**: Cómo corregirlo

## 🚨 Advertencia Legal

Este software es solo para fines educativos y de seguridad autorizada. El uso no autorizado de herramientas de seguridad puede ser ilegal. Solo usa SentinelCore en sistemas que posees o tienes permiso explícito para probar.

## 📞 Soporte

Para problemas, preguntas o sugerencias:
- Abre un issue en el repositorio
- Revisa la documentación en los archivos .md
- Consulta los ejemplos en el código

## 🎉 Características Destacadas

✅ **100% Propio**: No depende de SonarQube o OWASP ZAP  
✅ **Multi-lenguaje**: Soporta 8+ lenguajes de programación  
✅ **50+ Vulnerabilidades**: Cobertura completa OWASP Top 10 y más  
✅ **Interfaz Intuitiva**: Estilo hacker/terminal fácil de usar  
✅ **Análisis Avanzado**: 10+ técnicas de descubrimiento de información  
✅ **Exportación Múltiple**: TXT, JSON, Excel  
✅ **Bypass 403**: Técnicas avanzadas para evadir restricciones  
✅ **Technology Fingerprinting**: Identificación precisa de versiones  
✅ **API Discovery**: Descubrimiento automático de endpoints  
✅ **Source Code Detection**: Detecta código fuente expuesto  

---

**Desarrollado con ❤️ para la comunidad de seguridad**
