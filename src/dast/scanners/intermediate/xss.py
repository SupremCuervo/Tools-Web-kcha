"""
Scanner de XSS (Cross-Site Scripting)
"""
from typing import List, Dict, Any, Optional
from ..base import BaseScanner, Severity
import requests
import re


class XSSScanner(BaseScanner):
	"""Escanea vulnerabilidades de XSS"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		# Payloads de prueba para XSS
		self.payloads = [
			"<script>alert('XSS')</script>",
			"<img src=x onerror=alert('XSS')>",
			"<svg onload=alert('XSS')>",
			"javascript:alert('XSS')",
			"'><script>alert('XSS')</script>",
			"<iframe src=javascript:alert('XSS')>",
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea vulnerabilidades de XSS
		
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
				vulnerable = self._test_parameter(url, param, payload)
				if vulnerable:
					findings.append(self.create_finding(
						title="XSS (Cross-Site Scripting) Vulnerability",
						description=f"El parámetro '{param}' parece ser vulnerable a XSS.",
						severity=Severity.HIGH,
						url=url,
						evidence=f"Parámetro: {param}, Payload: {payload}",
						recommendation="Sanitiza y valida todos los inputs del usuario. Usa encoding apropiado para output."
					))
					break
		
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
							title="XSS (Cross-Site Scripting) Vulnerability",
							description=f"El campo '{field_name}' del formulario parece ser vulnerable a XSS.",
							severity=Severity.HIGH,
							url=form_url,
							evidence=f"Campo: {field_name}, Payload: {payload}",
							recommendation="Sanitiza todos los inputs y usa encoding apropiado al renderizar contenido HTML."
						))
						break
		
		return findings
	
	def _test_parameter(self, url: str, param: str, payload: str) -> bool:
		"""
		Prueba un parámetro con un payload XSS
		
		Args:
			url: URL base
			param: Nombre del parámetro
			payload: Payload a probar
		
		Returns:
			True si parece vulnerable
		"""
		try:
			params = {param: payload}
			response = requests.get(url, params=params, timeout=10)
			content = response.text
			
			# Verificar si el payload aparece sin encoding en la respuesta
			if payload in content:
				# El payload está reflejado, verificar si está ejecutable
				if self._is_executable_in_context(content, payload):
					return True
		
		except Exception:
			pass
		
		return False
	
	def _test_form_field(self, url: str, method: str, field_name: str, payload: str) -> bool:
		"""
		Prueba un campo de formulario con un payload XSS
		
		Args:
			url: URL del formulario
			method: Método HTTP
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
			
			content = response.text
			
			# Verificar si el payload aparece sin encoding
			if payload in content:
				if self._is_executable_in_context(content, payload):
					return True
		
		except Exception:
			pass
		
		return False
	
	def _is_executable_in_context(self, html: str, payload: str) -> bool:
		"""
		Verifica si un payload está en un contexto ejecutable
		
		Args:
			html: HTML de la respuesta
			payload: Payload a verificar
		
		Returns:
			True si está en contexto ejecutable
		"""
		# Buscar el payload en el HTML
		index = html.find(payload)
		if index == -1:
			return False
		
		# Verificar contexto alrededor del payload
		context_before = html[max(0, index - 50):index].lower()
		context_after = html[index + len(payload):index + len(payload) + 50].lower()
		
		# Contextos peligrosos
		dangerous_contexts = [
			'<script',
			'onerror=',
			'onload=',
			'onclick=',
			'javascript:',
			'<iframe',
			'<img',
			'<svg',
		]
		
		for context in dangerous_contexts:
			if context in context_before or context in context_after:
				return True
		
		return False

