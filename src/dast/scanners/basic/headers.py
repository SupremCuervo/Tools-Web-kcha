"""
Scanner de headers de seguridad
"""
from typing import List, Dict, Any, Optional
from ..base import BaseScanner, Severity
import requests


class HeadersScanner(BaseScanner):
	"""Escanea headers de seguridad HTTP"""
	
	def __init__(self, level: str = "basic"):
		super().__init__(level)
		# Headers de seguridad importantes
		self.security_headers = {
			'X-Content-Type-Options': 'nosniff',
			'X-Frame-Options': ['DENY', 'SAMEORIGIN'],
			'X-XSS-Protection': '1; mode=block',
			'Strict-Transport-Security': None,  # Cualquier valor es bueno
			'Content-Security-Policy': None,  # Cualquier valor es bueno
			'Referrer-Policy': None,
		}
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea headers de seguridad
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		headers = endpoint.get('headers', {})
		
		# Verificar headers de seguridad faltantes
		for header_name, expected_value in self.security_headers.items():
			if header_name not in headers:
				findings.append(self.create_finding(
					title=f"Missing Security Header: {header_name}",
					description=f"El header de seguridad {header_name} no está presente en la respuesta.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Header {header_name} no encontrado",
					recommendation=f"Agrega el header {header_name} a todas las respuestas HTTP."
				))
			elif expected_value is not None:
				# Verificar que el valor sea correcto
				actual_value = headers.get(header_name, '')
				if isinstance(expected_value, list):
					if actual_value not in expected_value:
						findings.append(self.create_finding(
							title=f"Incorrect Security Header Value: {header_name}",
							description=f"El header {header_name} tiene un valor incorrecto: {actual_value}",
							severity=Severity.LOW,
							url=url,
							evidence=f"{header_name}: {actual_value}",
							recommendation=f"Configura {header_name} con un valor seguro: {', '.join(expected_value)}"
						))
				elif actual_value != expected_value:
					findings.append(self.create_finding(
						title=f"Incorrect Security Header Value: {header_name}",
						description=f"El header {header_name} debería ser '{expected_value}' pero es '{actual_value}'",
						severity=Severity.LOW,
						url=url,
						evidence=f"{header_name}: {actual_value}",
						recommendation=f"Configura {header_name} con el valor '{expected_value}'"
					))
		
		# Verificar información sensible en headers
		sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
		for header_name in sensitive_headers:
			if header_name in headers:
				findings.append(self.create_finding(
					title=f"Information Disclosure: {header_name}",
					description=f"El header {header_name} expone información sobre la tecnología del servidor.",
					severity=Severity.INFO,
					url=url,
					evidence=f"{header_name}: {headers[header_name]}",
					recommendation=f"Considera remover o modificar el header {header_name} para no exponer información."
				))
		
		return findings

