"""
Scanner de CORS (Cross-Origin Resource Sharing) mal configurado
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests


class CORSScanner(BaseScanner):
	"""Escanea configuración insegura de CORS"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea configuración de CORS"""
		findings = []
		url = endpoint.get('url', '')
		
		try:
			# Probar con Origin malicioso
			headers = {
				'Origin': 'https://evil.com',
				'Access-Control-Request-Method': 'POST'
			}
			
			response = requests.options(url, headers=headers, timeout=5)
			cors_headers = {
				'Access-Control-Allow-Origin': response.headers.get('Access-Control-Allow-Origin'),
				'Access-Control-Allow-Credentials': response.headers.get('Access-Control-Allow-Credentials'),
				'Access-Control-Allow-Methods': response.headers.get('Access-Control-Allow-Methods'),
			}
			
			# Verificar si permite cualquier origen
			allow_origin = cors_headers.get('Access-Control-Allow-Origin')
			allow_credentials = cors_headers.get('Access-Control-Allow-Credentials', '').lower() == 'true'
			
			if allow_origin == '*' and allow_credentials:
				findings.append(self.create_finding(
					title="🚨 CORS - Configuración Crítica Insegura",
					description=(
						f"⚠️ VULNERABILIDAD CRÍTICA: CORS permite cualquier origen con credenciales.\n\n"
						f"📋 DETALLES:\n"
						f"• Access-Control-Allow-Origin: *\n"
						f"• Access-Control-Allow-Credentials: true\n"
						f"• Riesgo: CRÍTICO - Permite acceso desde cualquier origen\n\n"
						f"🔍 IMPACTO:\n"
						f"• Los atacantes pueden hacer requests desde sitios maliciosos\n"
						f"• Acceso a datos del usuario autenticado\n"
						f"• Robo de información sensible\n"
						f"• Violación de Same-Origin Policy\n\n"
						f"💡 SOLUCIÓN:\n"
						f"1. NUNCA uses '*' con allow-credentials: true\n"
						f"2. Especifica orígenes permitidos explícitamente\n"
						f"3. Valida el header Origin en el servidor\n"
						f"4. Usa whitelist de dominios permitidos"
					),
					severity=Severity.CRITICAL,
					url=url,
					evidence="Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true",
					recommendation="Configura CORS para permitir solo orígenes específicos y confiables."
				))
			elif allow_origin == '*':
				findings.append(self.create_finding(
					title="🚨 CORS - Permite Cualquier Origen",
					description="CORS está configurado para permitir cualquier origen (*).",
					severity=Severity.MEDIUM,
					url=url,
					evidence="Access-Control-Allow-Origin: *",
					recommendation="Especifica orígenes permitidos en lugar de usar '*'."
				))
		
		except Exception:
			pass
		
		return findings


