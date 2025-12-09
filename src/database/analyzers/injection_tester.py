"""
Tester de inyección SQL/NoSQL
"""
from typing import List, Dict, Any, Optional
import requests


class InjectionTester:
	"""Prueba vulnerabilidades de inyección en bases de datos"""
	
	def __init__(self):
		# Payloads para SQL injection
		self.sql_payloads = [
			"' OR '1'='1",
			"' UNION SELECT NULL--",
			"1' AND 1=1--",
			"1' AND 1=2--",
		]
		
		# Payloads para NoSQL injection
		self.nosql_payloads = [
			"'; return true; var x='",
			"'; return false; var x='",
			"'; sleep(5000); var x='",
		]
	
	def test_sql_injection(self, url: str, param: str, method: str = 'GET') -> Optional[Dict[str, Any]]:
		"""
		Prueba SQL injection en un parámetro
		
		Args:
			url: URL del endpoint
			param: Nombre del parámetro
			method: Método HTTP
		
		Returns:
			Dict con resultado si es vulnerable, None si no
		"""
		for payload in self.sql_payloads:
			try:
				if method.upper() == 'GET':
					response = requests.get(url, params={param: payload}, timeout=10)
				else:
					response = requests.post(url, data={param: payload}, timeout=10)
				
				# Verificar indicadores de SQL injection
				indicators = [
					'sql syntax',
					'mysql',
					'postgresql',
					'oracle',
					'unclosed quotation',
				]
				
				content_lower = response.text.lower()
				for indicator in indicators:
					if indicator in content_lower:
						return {
							'vulnerable': True,
							'payload': payload,
							'indicator': indicator,
							'severity': 'critical'
						}
			except Exception:
				continue
		
		return None
	
	def test_nosql_injection(self, url: str, param: str, method: str = 'GET') -> Optional[Dict[str, Any]]:
		"""
		Prueba NoSQL injection en un parámetro
		
		Args:
			url: URL del endpoint
			param: Nombre del parámetro
			method: Método HTTP
		
		Returns:
			Dict con resultado si es vulnerable, None si no
		"""
		for payload in self.nosql_payloads:
			try:
				if method.upper() == 'GET':
					response = requests.get(url, params={param: payload}, timeout=10)
				else:
					response = requests.post(url, data={param: payload}, timeout=10)
				
				# Verificar cambios en la respuesta
				normal_response = requests.get(url, timeout=10)
				if len(response.text) != len(normal_response.text):
					return {
						'vulnerable': True,
						'payload': payload,
						'severity': 'high'
					}
			except Exception:
				continue
		
		return None

