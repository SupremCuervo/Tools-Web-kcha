"""
Análisis de APIs REST
"""
import re
from typing import List, Dict, Any, Optional
import requests
from ..scanners.base import BaseScanner, Severity


class RESTAnalyzer(BaseScanner):
	"""Analizador de APIs REST"""
	
	def __init__(self, level: str = "intermediate"):
		"""
		Inicializa el analizador REST
		
		Args:
			level: Nivel de análisis
		"""
		super().__init__(level)
		self.name = "REST API Analyzer"
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea un endpoint (requerido por BaseScanner)
		
		Args:
			endpoint: Dict con información del endpoint (puede contener 'url')
		
		Returns:
			Lista de hallazgos
		"""
		url = endpoint.get('url') if isinstance(endpoint, dict) else str(endpoint)
		if not url:
			return []
		
		return self.analyze(url)
	
	def analyze(self, url: str, **kwargs) -> List[Dict[str, Any]]:
		"""
		Analiza una API REST
		
		Args:
			url: URL base de la API
			**kwargs: Argumentos adicionales
		
		Returns:
			Lista de hallazgos
		"""
		findings = []
		
		# Normalizar URL
		if not url.endswith('/'):
			url = url + '/'
		
		# Intentar descubrir endpoints comunes
		common_endpoints = self._discover_endpoints(url)
		
		# Analizar cada endpoint
		for endpoint in common_endpoints:
			endpoint_findings = self._analyze_endpoint(endpoint, url)
			findings.extend(endpoint_findings)
		
		# Buscar documentación OpenAPI/Swagger
		swagger_findings = self._check_swagger_docs(url)
		findings.extend(swagger_findings)
		
		return findings
	
	def _discover_endpoints(self, base_url: str) -> List[str]:
		"""
		Descubre endpoints comunes de la API
		
		Args:
			base_url: URL base
		
		Returns:
			Lista de endpoints descubiertos
		"""
		endpoints = []
		common_paths = [
			'api', 'api/v1', 'api/v2', 'rest', 'rest/api',
			'users', 'products', 'items', 'data', 'info',
			'health', 'status', 'version'
		]
		
		for path in common_paths:
			test_url = base_url.rstrip('/') + '/' + path
			try:
				response = requests.get(test_url, timeout=5, allow_redirects=False)
				if response.status_code in [200, 201, 401, 403]:
					endpoints.append(test_url)
			except Exception:
				continue
		
		return endpoints
	
	def _analyze_endpoint(self, endpoint: str, base_url: str) -> List[Dict[str, Any]]:
		"""
		Analiza un endpoint específico
		
		Args:
			endpoint: URL del endpoint
			base_url: URL base
		
		Returns:
			Lista de hallazgos
		"""
		findings = []
		
		# Probar diferentes métodos HTTP
		methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']
		
		for method in methods:
			try:
				response = requests.request(
					method,
					endpoint,
					timeout=5,
					allow_redirects=False
				)
				
				# Verificar si permite métodos peligrosos
				if method in ['PUT', 'DELETE', 'PATCH'] and response.status_code not in [405, 501]:
					findings.append({
						'title': f'Método HTTP {method} permitido en {endpoint}',
						'description': f'El endpoint permite el método {method} que puede ser peligroso si no está protegido adecuadamente.',
						'severity': Severity.MEDIUM.value,
						'url': endpoint,
						'method': method,
						'status_code': response.status_code,
						'source': 'DAST',
						'recommendation': 'Asegúrate de que los métodos HTTP peligrosos estén protegidos con autenticación y autorización adecuadas.'
					})
				
				# Verificar headers de seguridad
				security_headers = ['X-Content-Type-Options', 'X-Frame-Options', 'X-XSS-Protection']
				missing_headers = []
				
				for header in security_headers:
					if header not in response.headers:
						missing_headers.append(header)
				
				if missing_headers:
					findings.append({
						'title': f'Headers de seguridad faltantes en {endpoint}',
						'description': f'El endpoint no incluye los siguientes headers de seguridad: {", ".join(missing_headers)}',
						'severity': Severity.LOW.value,
						'url': endpoint,
						'method': method,
						'source': 'DAST',
						'recommendation': 'Agrega headers de seguridad apropiados para proteger contra ataques comunes.'
					})
				
			except Exception:
				continue
		
		return findings
	
	def _check_swagger_docs(self, base_url: str) -> List[Dict[str, Any]]:
		"""
		Verifica si hay documentación Swagger/OpenAPI expuesta
		
		Args:
			base_url: URL base
		
		Returns:
			Lista de hallazgos
		"""
		findings = []
		swagger_paths = [
			'swagger.json',
			'swagger.yaml',
			'api-docs',
			'openapi.json',
			'openapi.yaml',
			'api/swagger.json',
			'v1/swagger.json'
		]
		
		for path in swagger_paths:
			test_url = base_url.rstrip('/') + '/' + path
			try:
				response = requests.get(test_url, timeout=5)
				if response.status_code == 200:
					content_type = response.headers.get('Content-Type', '')
					if 'json' in content_type or 'yaml' in content_type:
						findings.append({
							'title': f'Documentación API expuesta en {test_url}',
							'description': 'La documentación de la API está públicamente accesible, lo que puede revelar información sensible sobre la estructura de la API.',
							'severity': Severity.MEDIUM.value,
							'url': test_url,
							'source': 'DAST',
							'recommendation': 'Considera proteger la documentación de la API con autenticación o restringir el acceso solo a desarrolladores autorizados.'
						})
			except Exception:
				continue
		
		return findings

