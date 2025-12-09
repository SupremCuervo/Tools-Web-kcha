"""
Scanner de SSRF (Server-Side Request Forgery)
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
from urllib.parse import urlencode


class SSRFScanner(BaseScanner):
	"""Escanea vulnerabilidades de SSRF"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# URLs de prueba para SSRF
		self.test_urls = [
			'http://127.0.0.1',
			'http://localhost',
			'http://0.0.0.0',
			'http://169.254.169.254/latest/meta-data/',  # AWS metadata
			'http://metadata.google.internal/',  # GCP metadata
			'http://169.254.169.254/metadata/instance',  # Azure metadata
			'file:///etc/passwd',
			'file:///C:/Windows/System32/drivers/etc/hosts',
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea vulnerabilidades de SSRF"""
		findings = []
		url = endpoint.get('url', '')
		url_params = endpoint.get('url_params', [])
		forms = endpoint.get('forms', [])
		
		# Probar parámetros de URL que parecen aceptar URLs
		url_param_names = ['url', 'link', 'uri', 'path', 'file', 'src', 'target', 'destination']
		
		for param in url_params:
			if any(name in param.lower() for name in url_param_names):
				for test_url in self.test_urls:
					vulnerable = self._test_ssrf(url, param, test_url)
					if vulnerable:
						findings.append(self.create_finding(
							title="🚨 SSRF (Server-Side Request Forgery) Vulnerability",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: El parámetro '{param}' permite SSRF.\n\n"
								f"📋 DETALLES:\n"
								f"• Parámetro: {param}\n"
								f"• URL de prueba: {test_url}\n"
								f"• Riesgo: ALTO - Acceso a recursos internos\n\n"
								f"🔍 IMPACTO:\n"
								f"• Acceso a servicios internos (localhost)\n"
								f"• Acceso a metadata de cloud providers\n"
								f"• Escaneo de puertos internos\n"
								f"• Acceso a archivos locales\n"
								f"• Bypass de firewalls\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Implementa whitelist de URLs permitidas\n"
								f"2. Valida que las URLs sean públicas\n"
								f"3. Bloquea protocolos peligrosos (file://, gopher://)\n"
								f"4. Bloquea IPs privadas y localhost\n"
								f"5. Usa un servicio proxy para validar URLs"
							),
							severity=Severity.HIGH,
							url=url,
							evidence=f"Parámetro: {param}, URL de prueba: {test_url}",
							recommendation="Implementa validación estricta de URLs y whitelist de dominios permitidos."
						))
						break
		
		# Probar campos de formularios
		for form in forms:
			form_url = form.get('action', url)
			method = form.get('method', 'GET')
			fields = form.get('fields', [])
			
			for field in fields:
				field_name = field.get('name', '').lower()
				if any(name in field_name for name in url_param_names):
					for test_url in self.test_urls:
						vulnerable = self._test_form_ssrf(form_url, method, field.get('name', ''), test_url)
						if vulnerable:
							findings.append(self.create_finding(
								title="🚨 SSRF Vulnerability in Form",
								description=f"El campo '{field.get('name', '')}' del formulario permite SSRF.",
								severity=Severity.HIGH,
								url=form_url,
								evidence=f"Campo: {field.get('name', '')}, URL: {test_url}",
								recommendation="Valida y restringe las URLs que se pueden usar en este campo."
							))
							break
		
		return findings
	
	def _test_ssrf(self, url: str, param: str, test_url: str) -> bool:
		"""Prueba SSRF en un parámetro"""
		try:
			params = {param: test_url}
			response = requests.get(url, params=params, timeout=5, allow_redirects=False)
			
			# Indicadores de SSRF exitoso
			indicators = [
				'root:', '/bin/bash', 'localhost', '127.0.0.1',
				'aws', 'metadata', 'instance-id', 'ami-id'
			]
			
			response_text = response.text.lower()
			return any(indicator in response_text for indicator in indicators)
		except Exception:
			return False
	
	def _test_form_ssrf(self, form_url: str, method: str, field_name: str, test_url: str) -> bool:
		"""Prueba SSRF en un campo de formulario"""
		try:
			data = {field_name: test_url}
			
			if method.upper() == 'POST':
				response = requests.post(form_url, data=data, timeout=5, allow_redirects=False)
			else:
				response = requests.get(form_url, params=data, timeout=5, allow_redirects=False)
			
			indicators = ['root:', '/bin/bash', 'localhost', '127.0.0.1', 'aws', 'metadata']
			response_text = response.text.lower()
			return any(indicator in response_text for indicator in indicators)
		except Exception:
			return False


