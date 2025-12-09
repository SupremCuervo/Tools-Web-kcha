"""
Scanner de exposición de información sensible
"""
import re
from typing import List, Dict, Any, Optional
from ..base import BaseScanner, Severity
from ...bypass_403 import Bypass403
import requests


class InfoDisclosureScanner(BaseScanner):
	"""Escanea exposición de información sensible"""
	
	def __init__(self, level: str = "basic"):
		super().__init__(level)
		self.bypass_403 = Bypass403(timeout=10)
		# Patrones de información sensible
		self.sensitive_patterns = [
			(r'password["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Password exposed'),
			(r'api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'API key exposed'),
			(r'secret["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Secret exposed'),
			(r'BEGIN\s+(RSA\s+)?PRIVATE\s+KEY', 'Private key exposed'),
			(r'-----BEGIN', 'Certificate or key exposed'),
			(r'connectionString["\']?\s*[:=]', 'Database connection string'),
			(r'jdbc:', 'JDBC connection string'),
		]
		
		# Mensajes de error comunes que exponen información
		self.error_patterns = [
			(r'stack trace', 'Stack trace exposed'),
			(r'at\s+\w+\.\w+\(', 'Stack trace exposed'),
			(r'file not found', 'File path exposed'),
			(r'permission denied', 'File system information'),
			(r'database error', 'Database information'),
			(r'sql syntax error', 'SQL error exposed'),
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea exposición de información sensible
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		
		# Obtener el contenido de la respuesta
		try:
			response = requests.get(url, timeout=10, allow_redirects=True)
			
			# Detectar errores 403 como hallazgo informativo
			if response.status_code == 403:
				# Intentar bypass 403
				bypass_results = self.bypass_403.attempt_bypass(url)
				
				# Construir descripción con resultados de bypass
				description = (
					f"El servidor rechazó el acceso a {url} con código 403 (Forbidden). "
					f"Esto puede indicar protección por WAF, restricciones de acceso, o recursos que requieren autenticación.\n\n"
				)
				
				if bypass_results['successful_bypasses']:
					description += f"⚠️ BYPASS EXITOSO: Se encontraron {len(bypass_results['successful_bypasses'])} métodos para acceder al recurso:\n\n"
					
					for bypass in bypass_results['successful_bypasses'][:5]:  # Mostrar primeros 5
						technique = bypass.get('technique', 'unknown')
						if technique == 'user_agent':
							description += f"  • User-Agent: {bypass.get('user_agent', 'N/A')[:50]}... (Status: {bypass.get('status')})\n"
						elif technique == 'http_method':
							description += f"  • Método HTTP: {bypass.get('method')} (Status: {bypass.get('status')})\n"
						elif technique == 'bypass_headers':
							description += f"  • Headers de bypass: {list(bypass.get('headers', {}).keys())} (Status: {bypass.get('status')})\n"
						elif technique == 'path_variation':
							description += f"  • Path alternativo: {bypass.get('url')} (Status: {bypass.get('status')})\n"
						else:
							description += f"  • {technique}: {bypass.get('url', url)} (Status: {bypass.get('status')})\n"
					
					if bypass_results['accessible_paths']:
						description += f"\n📁 Paths accesibles encontrados:\n"
						for path in bypass_results['accessible_paths'][:5]:
							description += f"  • {path}\n"
					
					description += "\n🔴 VULNERABILIDAD: El servidor permite bypass de restricciones 403, lo que indica configuración de seguridad débil."
					
					severity = Severity.HIGH
					recommendation = (
						"El servidor permite evadir restricciones 403 mediante técnicas simples. "
						"Refuerza la configuración del servidor/WAF para prevenir estos bypass. "
						"Implementa validación consistente de acceso en todos los métodos y paths."
					)
				else:
					description += "✅ No se encontraron métodos de bypass. El servidor tiene protección robusta."
					severity = Severity.INFO
					recommendation = (
						"Verifica si el acceso debería estar permitido. "
						"Si es un recurso protegido, esto es esperado. "
						"Si debería ser público, revisa la configuración del servidor o WAF."
					)
				
				evidence = f"Status Code: 403, Response Headers: {dict(list(response.headers.items())[:5])}"
				if bypass_results['successful_bypasses']:
					evidence += f"\nBypass encontrados: {len(bypass_results['successful_bypasses'])}"
				
				findings.append(self.create_finding(
					title="Access Forbidden (403)" + (" - BYPASS POSIBLE" if bypass_results['successful_bypasses'] else ""),
					description=description,
					severity=severity,
					url=url,
					evidence=evidence,
					recommendation=recommendation
				))
				
				# Si se encontraron paths accesibles, intentar analizarlos también
				if bypass_results['accessible_paths']:
					for accessible_url in bypass_results['accessible_paths'][:3]:  # Analizar primeros 3
						try:
							accessible_response = requests.get(accessible_url, timeout=10, allow_redirects=True)
							if accessible_response.status_code == 200:
								# Analizar el contenido accesible
								accessible_content = accessible_response.text.lower()
								# Buscar información sensible en el contenido accesible
								for pattern, title in self.sensitive_patterns:
									if re.search(pattern, accessible_content, re.IGNORECASE):
										findings.append(self.create_finding(
											title=f"{title} (en path accesible)",
											description=f"Se encontró posible {title.lower()} en {accessible_url} (accesible mediante bypass 403).",
											severity=Severity.HIGH,
											url=accessible_url,
											evidence=f"Path accesible mediante bypass 403",
											recommendation="Asegúrate de que información sensible no sea accesible mediante técnicas de bypass."
										))
						except Exception:
							continue
				
				# Continuar con el análisis aunque sea 403
			
			content = response.text.lower()
			
			# Buscar patrones de información sensible
			for pattern, title in self.sensitive_patterns:
				matches = re.finditer(pattern, content, re.IGNORECASE)
				for match in matches:
					findings.append(self.create_finding(
						title=title,
						description=f"Se encontró posible {title.lower()} en la respuesta del servidor.",
						severity=Severity.HIGH,
						url=url,
						evidence=match.group(0)[:100],  # Primeros 100 caracteres
						recommendation="Asegúrate de que información sensible no se exponga en respuestas HTTP."
					))
			
			# Buscar mensajes de error que exponen información
			for pattern, title in self.error_patterns:
				if re.search(pattern, content, re.IGNORECASE):
					findings.append(self.create_finding(
						title=title,
						description=f"Se detectó un mensaje de error que puede exponer información del sistema.",
						severity=Severity.MEDIUM,
						url=url,
						evidence="Mensaje de error detectado en respuesta",
						recommendation="Configura mensajes de error genéricos que no expongan información del sistema."
					))
					break  # Solo reportar una vez por endpoint
		
		except Exception:
			# Si no se puede obtener la respuesta, continuar
			pass
		
		return findings

