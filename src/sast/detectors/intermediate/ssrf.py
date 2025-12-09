"""
Detector de SSRF (Server-Side Request Forgery)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class SSRFDetector(BaseDetector):
	"""Detecta vulnerabilidades de SSRF"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# Funciones que hacen requests HTTP
		self.http_functions = [
			'requests.get', 'requests.post', 'requests.put', 'requests.delete',
			'urllib.request.urlopen', 'urllib2.urlopen', 'httplib.HTTPConnection',
			'http.client.HTTPConnection', 'curl_exec', 'file_get_contents',
			'fetch', 'axios.get', 'axios.post', 'http.get', 'http.post',
			'HttpClient', 'WebClient', 'HttpWebRequest'
		]
		
		# Patrones peligrosos de URLs
		self.dangerous_url_patterns = [
			r'http://127\.0\.0\.1',
			r'http://localhost',
			r'http://0\.0\.0\.0',
			r'http://169\.254\.169\.254',  # AWS metadata
			r'http://192\.168\.',
			r'http://10\.',
			r'http://172\.(1[6-9]|2[0-9]|3[01])\.',
			r'file://',
			r'gopher://',
			r'dict://',
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de SSRF"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones HTTP que usan input del usuario
		for func_name in self.http_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si usa input del usuario sin validación
				user_input_patterns = [
					r'request\.', r'input\(', r'argv', r'\$_GET', r'\$_POST',
					r'req\.', r'params\.', r'query\.', r'body\.'
				]
				
				has_user_input = any(re.search(pattern, line, re.IGNORECASE) for pattern in user_input_patterns)
				
				if has_user_input:
					# Verificar si hay validación de URL
					has_validation = False
					start_line = max(0, line_num - 5)
					end_line = min(len(lines), line_num + 5)
					context = '\n'.join(lines[start_line:end_line])
					
					validation_patterns = [
						r'whitelist', r'allowlist', r'validate.*url',
						r'check.*url', r'is.*allowed', r'url.*valid'
					]
					
					has_validation = any(re.search(pattern, context, re.IGNORECASE) for pattern in validation_patterns)
					
					# Verificar si contiene URLs peligrosas
					has_dangerous_url = any(re.search(pattern, line, re.IGNORECASE) for pattern in self.dangerous_url_patterns)
					
					if not has_validation or has_dangerous_url:
						findings.append(self.create_finding(
							title="🚨 SSRF (Server-Side Request Forgery) - Request HTTP con Input del Usuario",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {func_name} con input del usuario sin validación adecuada.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: ALTO - SSRF puede permitir acceso a recursos internos\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden hacer que el servidor haga requests a URLs internas\n"
								f"• Acceso a servicios internos (localhost, 127.0.0.1)\n"
								f"• Acceso a metadata de cloud (AWS, Azure, GCP)\n"
								f"• Escaneo de puertos internos\n"
								f"• Acceso a archivos locales mediante file://\n"
								f"• Bypass de firewalls y restricciones de red\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una API acepta una URL y la usa directamente:\n"
								f"  url = request.GET.get('url')\n"
								f"  response = requests.get(url)\n"
								f"Un atacante podría enviar: http://169.254.169.254/latest/meta-data/\n"
								f"Para acceder a metadata de AWS\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Implementa whitelist de URLs permitidas\n"
								f"2. Valida que las URLs sean públicas (no localhost, no IPs privadas)\n"
								f"3. Usa un servicio proxy para validar URLs\n"
								f"4. Bloquea protocolos peligrosos (file://, gopher://, dict://)\n"
								f"5. Implementa rate limiting para prevenir abuso\n"
								f"6. Usa DNS rebinding protection"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: requests.get(user_provided_url)\n"
								"✅ BIEN:\n"
								"  allowed_domains = ['example.com', 'api.example.com']\n"
								"  parsed = urlparse(user_url)\n"
								"  if parsed.netloc not in allowed_domains:\n"
								"      raise ValueError('URL no permitida')\n"
								"  requests.get(user_url)\n\n"
								"O usa una librería de validación de URLs segura."
							)
						))
		
		return findings


