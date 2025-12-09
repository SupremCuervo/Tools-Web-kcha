"""
Fuzzer avanzado para pruebas de seguridad
"""
import random
import string
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
import time


class Fuzzer(BaseScanner):
	"""Fuzzer avanzado para encontrar vulnerabilidades mediante pruebas exhaustivas"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		# Payloads de fuzzing
		self.fuzz_payloads = [
			# Buffer overflow
			'A' * 1000,
			'A' * 10000,
			# Format string
			'%s%s%s%s%s',
			'%n%n%n%n',
			# Command injection
			'; ls',
			'| cat /etc/passwd',
			'`whoami`',
			'$(id)',
			# Path traversal
			'../../../etc/passwd',
			'..\\..\\..\\windows\\system32\\config\\sam',
			# LDAP injection
			'*)(&',
			'*))%00',
			# XPath injection
			"' or '1'='1",
			"' or 1=1 or ''='",
		]
		
		# Generar payloads aleatorios
		for _ in range(20):
			random_payload = ''.join(random.choices(string.ascii_letters + string.digits + string.punctuation, k=random.randint(10, 100)))
			self.fuzz_payloads.append(random_payload)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea un endpoint con fuzzing avanzado
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		url_params = endpoint.get('url_params', [])
		forms = endpoint.get('forms', [])
		
		# Fuzzear parámetros de URL
		for param in url_params:
			for payload in self.fuzz_payloads[:10]:  # Limitar para no ser demasiado agresivo
				result = self._fuzz_parameter(url, param, payload)
				if result:
					findings.append(result)
					break  # Solo reportar una vez por parámetro
		
		# Fuzzear formularios
		for form in forms:
			form_url = form.get('action', url)
			method = form.get('method', 'POST')
			fields = form.get('fields', [])
			
			for field in fields:
				field_name = field.get('name', '')
				if not field_name:
					continue
				
				for payload in self.fuzz_payloads[:10]:
					result = self._fuzz_form_field(form_url, method, field_name, payload)
					if result:
						findings.append(result)
						break
		
		return findings
	
	def _fuzz_parameter(self, url: str, param: str, payload: str) -> Dict[str, Any]:
		"""Fuzzea un parámetro de URL"""
		try:
			params = {param: payload}
			response = requests.get(url, params=params, timeout=5)
			
			# Detectar errores de aplicación
			if response.status_code >= 500:
				return self.create_finding(
					title="Potential Application Error",
					description=f"El parámetro '{param}' causó un error del servidor (500) con payload de fuzzing.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Status: {response.status_code}, Payload: {payload[:50]}",
					recommendation="Implementa manejo de errores adecuado y validación de inputs para prevenir crashes."
				)
			
			# Detectar información expuesta en errores
			error_keywords = ['error', 'exception', 'traceback', 'stack trace', 'fatal']
			content_lower = response.text.lower()
			if any(keyword in content_lower for keyword in error_keywords):
				return self.create_finding(
					title="Information Disclosure via Error",
					description=f"El parámetro '{param}' causó que se exponga información en mensajes de error.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Payload: {payload[:50]}",
					recommendation="No expongas información detallada de errores a usuarios finales. Usa logging para debugging."
				)
		
		except Exception as e:
			# Timeout o error de conexión puede indicar DoS
			if 'timeout' in str(e).lower() or 'timed out' in str(e).lower():
				return self.create_finding(
					title="Potential DoS Vulnerability",
					description=f"El parámetro '{param}' causó un timeout con payload de fuzzing, lo cual puede indicar vulnerabilidad a DoS.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Payload: {payload[:50]}",
					recommendation="Implementa límites de tamaño y validación de inputs para prevenir DoS."
				)
		
		return None
	
	def _fuzz_form_field(self, url: str, method: str, field_name: str, payload: str) -> Dict[str, Any]:
		"""Fuzzea un campo de formulario"""
		try:
			data = {field_name: payload}
			
			if method.upper() == 'GET':
				response = requests.get(url, params=data, timeout=5)
			else:
				response = requests.post(url, data=data, timeout=5)
			
			# Similar a _fuzz_parameter
			if response.status_code >= 500:
				return self.create_finding(
					title="Potential Application Error",
					description=f"El campo '{field_name}' causó un error del servidor con payload de fuzzing.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Payload: {payload[:50]}",
					recommendation="Implementa validación y sanitización de todos los inputs del formulario."
				)
		
		except Exception:
			pass
		
		return None

