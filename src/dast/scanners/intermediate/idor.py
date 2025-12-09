"""
Scanner de IDOR (Insecure Direct Object References)
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
import random
import string


class IDORScanner(BaseScanner):
	"""Escanea vulnerabilidades de IDOR"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea vulnerabilidades de IDOR"""
		findings = []
		url = endpoint.get('url', '')
		url_params = endpoint.get('url_params', [])
		
		# Parámetros que comúnmente contienen IDs de objetos
		id_param_names = ['id', 'user_id', 'account_id', 'order_id', 'file_id', 'document_id', 'record_id']
		
		for param in url_params:
			if any(name in param.lower() for name in id_param_names):
				# Probar con IDs diferentes (secuenciales, otros usuarios, etc.)
				test_ids = [
					'1', '2', '100', '999',
					'admin', 'administrator',
					'0', '-1',
					''.join(random.choices(string.digits, k=6))
				]
				
				for test_id in test_ids:
					accessible = self._test_idor(url, param, test_id)
					if accessible:
						findings.append(self.create_finding(
							title="🚨 IDOR (Insecure Direct Object Reference) - Acceso a Objetos sin Autorización",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: El parámetro '{param}' permite acceso a objetos sin verificación de autorización.\n\n"
								f"📋 DETALLES:\n"
								f"• Parámetro: {param}\n"
								f"• ID probado: {test_id}\n"
								f"• Riesgo: ALTO - Acceso no autorizado a recursos\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los usuarios pueden acceder a recursos de otros usuarios\n"
								f"• Exposición de datos personales\n"
								f"• Violación de privacidad\n"
								f"• Posible escalada de privilegios\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si un usuario puede cambiar el ID en la URL:\n"
								f"  /user/profile?id=123 (propio)\n"
								f"  /user/profile?id=456 (de otro usuario)\n"
								f"Puede acceder a información de otros usuarios\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Verifica autorización para cada objeto accedido\n"
								f"2. Usa tokens o hashes en lugar de IDs secuenciales\n"
								f"3. Implementa control de acceso a nivel de objeto\n"
								f"4. Valida que el usuario tenga permiso para el recurso\n"
								f"5. Usa UUIDs o IDs no predecibles"
							),
							severity=Severity.HIGH,
							url=url,
							evidence=f"Parámetro: {param}, ID accesible: {test_id}",
							recommendation="Implementa verificación de autorización para cada acceso a objeto."
						))
						break
		
		return findings
	
	def _test_idor(self, url: str, param: str, test_id: str) -> bool:
		"""Prueba IDOR en un parámetro"""
		try:
			params = {param: test_id}
			response = requests.get(url, params=params, timeout=5, allow_redirects=False)
			
			# Si la respuesta es exitosa y contiene datos, puede ser IDOR
			if response.status_code == 200:
				# Verificar si hay contenido que sugiere acceso a datos
				indicators = ['name', 'email', 'phone', 'address', 'profile', 'account', 'user']
				response_text = response.text.lower()
				
				# Si tiene varios indicadores, probablemente es IDOR
				indicator_count = sum(1 for indicator in indicators if indicator in response_text)
				return indicator_count >= 2
			
			return False
		except Exception:
			return False


