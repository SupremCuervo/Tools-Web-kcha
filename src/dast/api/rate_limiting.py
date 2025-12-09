"""
Análisis de rate limiting en APIs
"""
from typing import List, Dict, Any
import requests
import time
from ..scanners.base import BaseScanner, Severity


class RateLimitingAnalyzer(BaseScanner):
	"""Analizador de rate limiting"""
	
	def __init__(self, level: str = "intermediate"):
		"""
		Inicializa el analizador de rate limiting
		
		Args:
			level: Nivel de análisis
		"""
		super().__init__(level)
		self.name = "Rate Limiting Analyzer"
	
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
		Analiza el rate limiting de una API
		
		Args:
			url: URL a analizar
			**kwargs: Argumentos adicionales
		
		Returns:
			Lista de hallazgos
		"""
		findings = []
		
		# Realizar múltiples requests rápidos
		request_count = 20
		successful_requests = 0
		rate_limited = False
		
		start_time = time.time()
		
		for i in range(request_count):
			try:
				response = requests.get(url, timeout=5)
				if response.status_code == 200:
					successful_requests += 1
				elif response.status_code == 429:  # Too Many Requests
					rate_limited = True
					break
			except Exception:
				continue
			
			# Pequeña pausa para no saturar
			time.sleep(0.1)
		
		elapsed_time = time.time() - start_time
		
		# Si se permitieron muchas requests sin rate limiting
		if successful_requests >= 15 and not rate_limited:
			findings.append({
				'title': 'Rate limiting ausente o insuficiente',
				'description': f'Se permitieron {successful_requests} requests exitosos en {elapsed_time:.2f} segundos sin restricciones de rate limiting.',
				'severity': Severity.HIGH.value,
				'url': url,
				'requests_allowed': successful_requests,
				'time_elapsed': elapsed_time,
				'source': 'DAST',
				'recommendation': 'Implementa rate limiting para prevenir abuso de la API y ataques de fuerza bruta. Considera usar tokens, límites por IP, o autenticación.'
			})
		elif rate_limited:
			findings.append({
				'title': 'Rate limiting detectado',
				'description': 'La API implementa rate limiting correctamente.',
				'severity': Severity.INFO.value,
				'url': url,
				'source': 'DAST',
				'recommendation': 'El rate limiting está funcionando correctamente.'
			})
		
		return findings

