"""
Scanner para bypass de errores 403 (Forbidden) y enumeración de información
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
from urllib.parse import urljoin, urlparse, quote, unquote
import time


class ForbiddenBypassScanner(BaseScanner):
	"""Scanner para intentar bypass de errores 403 y enumerar información"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# User-Agents comunes para bypass
		self.user_agents = [
			'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
			'Googlebot/2.1',
			'Bingbot/2.0',
			'Mozilla/5.0 (compatible; Googlebot/2.1)',
			'curl/7.68.0',
			'python-requests/2.28.0',
			'',
		]
		
		# Headers adicionales para probar
		self.bypass_headers = [
			{'X-Forwarded-For': '127.0.0.1'},
			{'X-Real-IP': '127.0.0.1'},
			{'X-Originating-IP': '127.0.0.1'},
			{'X-Remote-IP': '127.0.0.1'},
			{'X-Remote-Addr': '127.0.0.1'},
			{'X-Forwarded-Host': 'localhost'},
			{'X-Host': 'localhost'},
			{'Referer': 'https://www.google.com/'},
			{'Origin': 'https://www.google.com'},
		]
		
		# Rutas comunes para enumerar
		self.common_paths = [
			'/robots.txt',
			'/sitemap.xml',
			'/sitemap_index.xml',
			'/.well-known/security.txt',
			'/.git/config',
			'/.env',
			'/config.php',
			'/web.config',
			'/package.json',
			'/composer.json',
			'/pom.xml',
			'/build.gradle',
			'/yarn.lock',
			'/package-lock.json',
			'/.gitignore',
			'/README.md',
			'/CHANGELOG.md',
			'/LICENSE',
			'/admin',
			'/administrator',
			'/wp-admin',
			'/phpmyadmin',
			'/api',
			'/api/v1',
			'/api/v2',
			'/docs',
			'/documentation',
			'/swagger',
			'/swagger-ui',
			'/api-docs',
		]
		
		# Variaciones de path para probar
		self.path_variations = [
			lambda p: p,  # Original
			lambda p: p + '/',  # Con trailing slash
			lambda p: p.upper(),  # Mayúsculas
			lambda p: p.lower(),  # Minúsculas
			lambda p: p + '%20',  # Espacio codificado
			lambda p: p + '%2e',  # Punto codificado
			lambda p: '../' + p,  # Path traversal
			lambda p: '....//....//' + p,  # Path traversal alternativo
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Intenta bypass de 403 y enumera información
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		status_code = endpoint.get('status_code', 0)
		
		# Solo procesar si hay un 403 o si no hay status_code (puede ser nuevo endpoint)
		if status_code != 403 and status_code != 0:
			return findings
		
		# Si hay 403, intentar bypass
		if status_code == 403:
			findings.extend(self._attempt_bypass(url))
		
		# Siempre intentar enumerar información
		findings.extend(self._enumerate_information(url))
		
		return findings
	
	def _attempt_bypass(self, url: str) -> List[Dict[str, Any]]:
		"""Intenta diferentes técnicas de bypass para 403"""
		findings = []
		parsed = urlparse(url)
		base_url = f"{parsed.scheme}://{parsed.netloc}"
		path = parsed.path or '/'
		
		# Probar diferentes User-Agents
		for ua in self.user_agents[:3]:  # Limitar a 3 para no ser muy lento
			try:
				headers = {'User-Agent': ua} if ua else {}
				response = requests.get(url, headers=headers, timeout=5, allow_redirects=False)
				
				if response.status_code == 200:
					findings.append(self.create_finding(
						title="403 Bypass via User-Agent",
						description=f"El acceso fue exitoso usando User-Agent: {ua or 'Empty'}. El servidor permite acceso con diferentes User-Agents.",
						severity=Severity.HIGH,
						url=url,
						evidence=f"Status: {response.status_code}, User-Agent: {ua or 'Empty'}",
						recommendation="El servidor no debería permitir bypass de 403 cambiando el User-Agent. Revisa la configuración del WAF/servidor."
					))
					break  # Si encontramos uno que funciona, no probar más
			except Exception:
				continue
		
		# Probar diferentes métodos HTTP
		methods = ['HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH']
		for method in methods:
			try:
				response = requests.request(method, url, timeout=5, allow_redirects=False)
				if response.status_code == 200:
					findings.append(self.create_finding(
						title=f"403 Bypass via HTTP Method",
						description=f"El método {method} permite acceso cuando GET devuelve 403. Esto puede indicar una configuración incorrecta del servidor.",
						severity=Severity.MEDIUM,
						url=url,
						evidence=f"Method: {method}, Status: {response.status_code}",
						recommendation="Todos los métodos HTTP deberían tener las mismas restricciones de acceso."
					))
					break
			except Exception:
				continue
		
		# Probar headers de bypass
		for bypass_header in self.bypass_headers[:3]:  # Limitar a 3
			try:
				response = requests.get(url, headers=bypass_header, timeout=5, allow_redirects=False)
				if response.status_code == 200:
					findings.append(self.create_finding(
						title="403 Bypass via Custom Headers",
						description=f"El acceso fue exitoso usando headers: {bypass_header}. El servidor puede estar confiando en headers manipulables.",
						severity=Severity.HIGH,
						url=url,
						evidence=f"Status: {response.status_code}, Headers: {bypass_header}",
						recommendation="No confíes en headers que pueden ser manipulados por el cliente. Valida la autenticación correctamente."
					))
					break
			except Exception:
				continue
		
		# Probar variaciones de path
		for variation in self.path_variations[:4]:  # Limitar a 4
			try:
				varied_path = variation(path)
				varied_url = urljoin(base_url, varied_path)
				response = requests.get(varied_url, timeout=5, allow_redirects=False)
				
				if response.status_code == 200 and varied_url != url:
					findings.append(self.create_finding(
						title="403 Bypass via Path Variation",
						description=f"El acceso fue exitoso usando path: {varied_path}. El servidor puede ser vulnerable a bypass mediante variaciones de path.",
						severity=Severity.MEDIUM,
						url=varied_url,
						evidence=f"Original: {url}, Bypass: {varied_url}, Status: {response.status_code}",
						recommendation="Normaliza y valida todos los paths antes de aplicar restricciones de acceso."
					))
					break
			except Exception:
				continue
		
		# Pequeña pausa para no ser agresivo
		time.sleep(0.1)
		
		return findings
	
	def _enumerate_information(self, url: str) -> List[Dict[str, Any]]:
		"""Enumera información y archivos comunes"""
		findings = []
		parsed = urlparse(url)
		base_url = f"{parsed.scheme}://{parsed.netloc}"
		
		# Probar rutas comunes
		for path in self.common_paths[:15]:  # Limitar a 15 para no ser muy lento
			try:
				test_url = urljoin(base_url, path)
				response = requests.get(test_url, timeout=5, allow_redirects=False)
				
				if response.status_code == 200:
					# Analizar el contenido para determinar el tipo
					content_type = response.headers.get('Content-Type', '').lower()
					content_length = len(response.content)
					
					# Detectar tipos de archivos sensibles
					if 'robots.txt' in path:
						findings.append(self.create_finding(
							title="robots.txt Exposed",
							description=f"El archivo robots.txt está accesible y puede revelar estructura del sitio.",
							severity=Severity.INFO,
							url=test_url,
							evidence=f"Status: {response.status_code}, Content-Length: {content_length}",
							recommendation="Revisa robots.txt para asegurarte de que no expone información sensible."
						))
					
					elif 'sitemap' in path:
						findings.append(self.create_finding(
							title="Sitemap Exposed",
							description=f"El sitemap está accesible y puede revelar todas las URLs del sitio.",
							severity=Severity.INFO,
							url=test_url,
							evidence=f"Status: {response.status_code}",
							recommendation="Considera proteger el sitemap si contiene información sensible."
						))
					
					elif any(sensitive in path for sensitive in ['.env', 'config.php', 'web.config', '.git']):
						findings.append(self.create_finding(
							title="Sensitive File Exposed",
							description=f"Se encontró un archivo potencialmente sensible accesible: {path}",
							severity=Severity.HIGH,
							url=test_url,
							evidence=f"Status: {response.status_code}, Path: {path}",
							recommendation="Los archivos de configuración y código fuente no deberían ser accesibles públicamente. Bloquea el acceso a estos archivos."
						))
					
					elif 'admin' in path.lower() or 'api' in path.lower():
						findings.append(self.create_finding(
							title="Admin/API Endpoint Discovered",
							description=f"Se descubrió un endpoint potencialmente sensible: {path}",
							severity=Severity.MEDIUM,
							url=test_url,
							evidence=f"Status: {response.status_code}, Path: {path}",
							recommendation="Verifica que estos endpoints estén correctamente protegidos con autenticación y autorización."
						))
					
					else:
						findings.append(self.create_finding(
							title="Common Path Discovered",
							description=f"Se encontró un path común accesible: {path}",
							severity=Severity.LOW,
							url=test_url,
							evidence=f"Status: {response.status_code}, Path: {path}",
							recommendation="Revisa si este path debería ser público o requiere protección."
						))
				
				# También reportar 403 en paths comunes (puede indicar que existen pero están protegidos)
				elif response.status_code == 403:
					if any(sensitive in path for sensitive in ['.env', 'config.php', 'web.config', '.git', 'admin']):
						findings.append(self.create_finding(
							title="Protected Sensitive Path Detected",
							description=f"Se detectó un path sensible protegido (403): {path}. Esto indica que el path existe pero está protegido.",
							severity=Severity.INFO,
							url=test_url,
							evidence=f"Status: {response.status_code}, Path: {path}",
							recommendation="Aunque está protegido, la existencia del path puede ser información útil para atacantes. Considera ocultar estos paths."
						))
				
				# Pequeña pausa
				time.sleep(0.05)
				
			except Exception:
				continue
		
		return findings

