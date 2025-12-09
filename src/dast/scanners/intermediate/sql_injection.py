"""
Scanner de SQL injection
"""
from typing import List, Dict, Any, Optional
from ..base import BaseScanner, Severity
import requests
from urllib.parse import urlencode


class SQLInjectionScanner(BaseScanner):
	"""Escanea vulnerabilidades de SQL injection"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		# Payloads de prueba para SQL injection
		self.payloads = [
			"' OR '1'='1",
			"' OR '1'='1' --",
			"' OR '1'='1' /*",
			"1' OR '1'='1",
			"admin'--",
			"admin'/*",
			"' UNION SELECT NULL--",
			"1' AND 1=1--",
			"1' AND 1=2--",
		]
		
		# Indicadores de SQL injection exitosa
		self.success_indicators = [
			'sql syntax',
			'mysql',
			'postgresql',
			'oracle',
			'sqlite',
			'warning: mysql',
			'unclosed quotation mark',
			'quoted string not properly terminated',
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea vulnerabilidades de SQL injection
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		url_params = endpoint.get('url_params', [])
		forms = endpoint.get('forms', [])
		
		# Probar parámetros de URL
		for param in url_params:
			for payload in self.payloads:
				vulnerable = self._test_parameter(url, param, payload, 'GET')
				if vulnerable:
					findings.append(self.create_finding(
						title="SQL Injection Vulnerability",
						description=f"El parámetro '{param}' parece ser vulnerable a SQL injection.",
						severity=Severity.CRITICAL,
						url=url,
						evidence=f"Parámetro: {param}, Payload: {payload}",
						recommendation="Usa prepared statements o parámetros parametrizados para todas las consultas SQL."
					))
					break  # Solo reportar una vez por parámetro
		
		# Probar campos de formularios
		for form in forms:
			form_url = form.get('action', url)
			method = form.get('method', 'GET')
			fields = form.get('fields', [])
			
			for field in fields:
				field_name = field.get('name', '')
				if not field_name:
					continue
				
				for payload in self.payloads:
					vulnerable = self._test_form_field(form_url, method, field_name, payload)
					if vulnerable:
						findings.append(self.create_finding(
							title="SQL Injection Vulnerability",
							description=f"El campo '{field_name}' del formulario parece ser vulnerable a SQL injection.",
							severity=Severity.CRITICAL,
							url=form_url,
							evidence=f"Campo: {field_name}, Payload: {payload}",
							recommendation="Valida y sanitiza todos los inputs del usuario antes de usarlos en consultas SQL."
						))
						break
		
		return findings
	
	def _test_parameter(self, url: str, param: str, payload: str, method: str) -> bool:
		"""
		Prueba un parámetro con un payload
		
		Args:
			url: URL base
			param: Nombre del parámetro
			payload: Payload a probar
			method: Método HTTP
		
		Returns:
			True si parece vulnerable
		"""
		try:
			params = {param: payload}
			
			if method.upper() == 'GET':
				response = requests.get(url, params=params, timeout=10)
			else:
				response = requests.post(url, data=params, timeout=10)
			
			content = response.text.lower()
			
			# Buscar indicadores de SQL injection
			for indicator in self.success_indicators:
				if indicator in content:
					return True
			
			# Comparar con respuesta normal
			normal_response = requests.get(url, timeout=10)
			if len(response.text) != len(normal_response.text):
				# La respuesta cambió, podría ser vulnerable
				return True
		
		except Exception:
			pass
		
		return False
	
	def _test_form_field(self, url: str, method: str, field_name: str, payload: str) -> bool:
		"""
		Prueba un campo de formulario con un payload
		
		Args:
			url: URL del formulario
			method: Método HTTP del formulario
			field_name: Nombre del campo
			payload: Payload a probar
		
		Returns:
			True si parece vulnerable
		"""
		try:
			data = {field_name: payload}
			
			if method.upper() == 'GET':
				response = requests.get(url, params=data, timeout=10)
			else:
				response = requests.post(url, data=data, timeout=10)
			
			content = response.text.lower()
			
			# Buscar indicadores de SQL injection
			for indicator in self.success_indicators:
				if indicator in content:
					return True
		
		except Exception:
			pass
		
		return False

