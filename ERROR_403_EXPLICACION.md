# Error 403 - Forbidden (Prohibido)

## ¿Qué es el Error 403?

El **Error 403 (Forbidden)** es un código de estado HTTP que indica que el servidor entendió la solicitud, pero **rechaza autorizarla**. A diferencia del 401 (Unauthorized), el 403 significa que el servidor sabe quién eres, pero no tienes permiso para acceder al recurso.

## Causas Comunes

1. **Falta de Permisos**: El usuario no tiene los permisos necesarios para acceder al recurso
2. **WAF (Web Application Firewall)**: Un firewall está bloqueando la solicitud
3. **Restricciones de IP**: El servidor bloquea tu dirección IP
4. **Autenticación Requerida**: Aunque el servidor te conoce, requiere autenticación adicional
5. **Configuración del Servidor**: El servidor está configurado para denegar acceso a ciertos recursos
6. **Rate Limiting**: Demasiadas solicitudes en poco tiempo

## En el Contexto de Análisis de Seguridad

### ¿Es un Problema de Seguridad?

**Depende del contexto:**

✅ **Es un hallazgo de seguridad si:**
- El recurso debería ser público pero está bloqueado incorrectamente
- Indica una configuración de seguridad demasiado restrictiva
- Puede ser evidencia de un WAF que está bloqueando análisis legítimos

⚠️ **No es necesariamente un problema si:**
- El recurso está correctamente protegido y requiere autenticación
- Es una restricción intencional y apropiada

### Cómo SentinelCore lo Maneja

SentinelCore detecta errores 403 y los reporta como hallazgos informativos porque:

1. **Puede indicar protección activa**: Un WAF o sistema de seguridad está funcionando
2. **Puede ser evidencia de recursos protegidos**: Indica que hay contenido que requiere autenticación
3. **Puede ayudar a mapear la aplicación**: Identifica áreas restringidas de la aplicación

## Soluciones y Recomendaciones

### Si Eres el Propietario del Sitio:

1. **Verifica la Configuración**: Asegúrate de que los recursos públicos sean accesibles
2. **Revisa Permisos**: Verifica que los usuarios tengan los permisos correctos
3. **Configura WAF Correctamente**: Si usas un WAF, asegúrate de que no bloquee análisis legítimos
4. **Implementa Autenticación**: Si el recurso debe ser privado, implementa autenticación adecuada

### Si Estás Analizando un Sitio:

1. **Intenta con Autenticación**: Si tienes credenciales, intenta autenticarte primero
2. **Verifica Headers**: Algunos sitios requieren headers específicos
3. **Revisa Rate Limiting**: Espera un momento si has hecho muchas solicitudes
4. **Documenta el Hallazgo**: Reporta el 403 como evidencia de protección o restricción

## Ejemplo de Respuesta 403

```
HTTP/1.1 403 Forbidden
Content-Type: text/html

<html>
<head><title>403 Forbidden</title></head>
<body>
<h1>Forbidden</h1>
<p>You don't have permission to access this resource.</p>
</body>
</html>
```

## En SentinelCore

Cuando SentinelCore encuentra un error 403 durante el análisis DAST:

- **Lo reporta como hallazgo informativo** (severidad: INFO)
- **Incluye la URL** que generó el 403
- **Sugiere verificar** si el acceso debería estar permitido
- **Puede indicar** la presencia de un WAF o sistema de protección

Esto te ayuda a:
- Mapear áreas protegidas de la aplicación
- Identificar posibles configuraciones de seguridad
- Entender mejor la arquitectura de seguridad del sitio

