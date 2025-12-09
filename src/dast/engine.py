"""
Motor DAST principal
"""
from typing import List, Dict, Any, Optional
from .crawler import WebCrawler
from .scanners.base import BaseScanner
from .scanners.basic.headers import HeadersScanner
from .scanners.basic.info_disclosure import InfoDisclosureScanner
from .scanners.intermediate.sql_injection import SQLInjectionScanner
from .scanners.intermediate.xss import XSSScanner
from .scanners.intermediate.ssrf import SSRFScanner
from .scanners.intermediate.path_traversal import PathTraversalScanner
from .scanners.intermediate.csrf import CSRFScanner
from .scanners.intermediate.idor import IDORScanner
from .scanners.intermediate.jwt import JWTScanner
from .scanners.intermediate.cors import CORSScanner
from .scanners.advanced.fuzzer import Fuzzer
from .scanners.advanced.authorization import AuthorizationScanner
from .scanners.advanced.timing import TimingScanner
from .scanners.advanced.clickjacking import ClickjackingScanner
from .scanners.advanced.nosql_injection import NoSQLInjectionScanner
from .scanners.advanced.weak_crypto import WeakCryptoScanner
from .scanners.advanced.forbidden_bypass import ForbiddenBypassScanner
from .api.rest_analyzer import RESTAnalyzer
from .api.rate_limiting import RateLimitingAnalyzer


class DASTEngine:
	"""Motor principal de análisis dinámico"""
	
	def __init__(self, analysis_level: str = "basic", timeout: int = 30, max_depth: int = 5):
		"""
		Inicializa el motor DAST
		
		Args:
			analysis_level: Nivel de análisis (basic, intermediate, advanced)
			timeout: Timeout para requests
			max_depth: Profundidad máxima de crawling
		"""
		self.analysis_level = analysis_level
		self.timeout = timeout
		self.max_depth = max_depth
		self.scanners = self._init_scanners()
	
	def _init_scanners(self) -> List[BaseScanner]:
		"""Inicializa los scanners según el nivel"""
		scanners = []
		
		# Scanners básicos (siempre incluidos)
		scanners.extend([
			HeadersScanner(level="basic"),
			InfoDisclosureScanner(level="basic"),
		])
		
		# Scanners intermedios
		if self.analysis_level in ("intermediate", "advanced"):
			scanners.extend([
				SQLInjectionScanner(level="intermediate"),
				XSSScanner(level="intermediate"),
				SSRFScanner(level="intermediate"),
				PathTraversalScanner(level="intermediate"),
				CSRFScanner(level="intermediate"),
				IDORScanner(level="intermediate"),
				JWTScanner(level="intermediate"),
				CORSScanner(level="intermediate"),
				RESTAnalyzer(level="intermediate"),
				RateLimitingAnalyzer(level="intermediate"),
			])
		
		# Scanners avanzados
		if self.analysis_level == "advanced":
			scanners.extend([
				Fuzzer(level="advanced"),
				AuthorizationScanner(level="advanced"),
				TimingScanner(level="advanced"),
				ClickjackingScanner(level="advanced"),
				NoSQLInjectionScanner(level="advanced"),
				WeakCryptoScanner(level="advanced"),
				ForbiddenBypassScanner(level="advanced"),
			])
		
		return scanners
	
	def analyze(self, target_url: str) -> List[Dict[str, Any]]:
		"""
		Analiza una aplicación web completa
		
		Args:
			target_url: URL de la aplicación a analizar
		
		Returns:
			Lista de todas las vulnerabilidades encontradas
		"""
		all_findings = []
		
		# Crawlear la aplicación
		crawler = WebCrawler(target_url, max_depth=self.max_depth, timeout=self.timeout)
		endpoints = crawler.crawl()
		
		# Escanear cada endpoint
		for endpoint in endpoints:
			# Asegurar que todos los endpoints tengan la estructura correcta
			if 'url' not in endpoint:
				continue
			
			for scanner in self.scanners:
				try:
					findings = scanner.scan(endpoint)
					all_findings.extend(findings)
				except Exception as e:
					# Continuar con otros scanners si uno falla
					# Debug: imprimir error solo si es importante
					if 'ForbiddenBypass' in str(type(scanner)):
						print(f"[DEBUG] Error en bypass scanner: {e}")
					continue
		
		return all_findings

