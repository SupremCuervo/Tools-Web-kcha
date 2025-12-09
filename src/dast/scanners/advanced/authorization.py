"""
Scanner de autorización y control de acceso
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests


class AuthorizationScanner(BaseScanner):
	"""Escanea vulnerabilidades de autorización y control de acceso"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea vulnerabilidades de autorización
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		
		# Probar acceso sin autenticación
		try:
			response = requests.get(url, timeout=10)
			
			# Si el endpoint requiere autenticación pero permite acceso sin ella
			if response.status_code == 200:
				# Verificar si hay indicadores de que debería requerir autenticación
				content_lower = response.text.lower()
				sensitive_keywords = ['admin', 'dashboard', 'settings', 'profile', 'account', 'delete', 'edit']
				
				if any(keyword in content_lower for keyword in sensitive_keywords):
					findings.append(self.create_finding(
						title="Potential Broken Access Control",
						description="El endpoint parece contener funcionalidades sensibles pero es accesible sin autenticación.",
						severity=Severity.HIGH,
						url=url,
						evidence=f"Status: {response.status_code}, Contiene palabras clave sensibles",
						recommendation="Implementa autenticación y autorización adecuadas para todos los endpoints sensibles."
					))
			
			# Verificar si hay información de usuarios expuesta
			if 'user' in response.text.lower() or 'id' in response.text.lower():
				# Buscar IDs de usuarios en la respuesta
				import re
				user_ids = re.findall(r'(?:user[_-]?id|id)[\s:=]+(\d+)', response.text, re.IGNORECASE)
				if user_ids:
					findings.append(self.create_finding(
						title="Potential IDOR Vulnerability",
						description="El endpoint expone IDs de usuarios, lo cual puede permitir IDOR (Insecure Direct Object Reference).",
						severity=Severity.MEDIUM,
						url=url,
						evidence=f"IDs encontrados: {user_ids[:5]}",
						recommendation="No expongas IDs internos directamente. Usa tokens o verificaciones de autorización."
					))
		
		except Exception:
			pass
		
		# Probar con diferentes métodos HTTP
		methods = ['POST', 'PUT', 'DELETE', 'PATCH']
		for method in methods:
			try:
				if method == 'POST':
					response = requests.post(url, timeout=5)
				elif method == 'PUT':
					response = requests.put(url, timeout=5)
				elif method == 'DELETE':
					response = requests.delete(url, timeout=5)
				elif method == 'PATCH':
					response = requests.patch(url, timeout=5)
				
				# Si permite métodos peligrosos sin autenticación
				if response.status_code in [200, 201, 204]:
					findings.append(self.create_finding(
						title="Unprotected HTTP Method",
						description=f"El método HTTP {method} está permitido sin autenticación adecuada.",
						severity=Severity.MEDIUM,
						url=url,
						evidence=f"Método: {method}, Status: {response.status_code}",
						recommendation="Restringe métodos HTTP peligrosos (PUT, DELETE, PATCH) y requiere autenticación para ellos."
					))
			
			except Exception:
				continue
		
		return findings

