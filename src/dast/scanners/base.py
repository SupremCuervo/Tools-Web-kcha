"""
Clase base para scanners DAST
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from enum import Enum


class Severity(Enum):
	"""Niveles de severidad"""
	CRITICAL = "critical"
	HIGH = "high"
	MEDIUM = "medium"
	LOW = "low"
	INFO = "info"


class BaseScanner(ABC):
	"""Clase base para todos los scanners DAST"""
	
	def __init__(self, level: str = "basic"):
		"""
		Inicializa el scanner
		
		Args:
			level: Nivel de análisis (basic, intermediate, advanced)
		"""
		self.level = level
		self.name = self.__class__.__name__
	
	@abstractmethod
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea un endpoint en busca de vulnerabilidades
		
		Args:
			endpoint: Información del endpoint a escanear
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		pass
	
	def create_finding(
		self,
		title: str,
		description: str,
		severity: Severity,
		url: str,
		evidence: Optional[str] = None,
		recommendation: Optional[str] = None
	) -> Dict[str, Any]:
		"""
		Crea un hallazgo de vulnerabilidad estandarizado
		
		Args:
			title: Título de la vulnerabilidad
			description: Descripción detallada
			severity: Nivel de severidad
			url: URL donde se encontró
			evidence: Evidencia de la vulnerabilidad
			recommendation: Recomendación para corregir
		
		Returns:
			Dict con el hallazgo
		"""
		return {
			'title': title,
			'description': description,
			'severity': severity.value,
			'url': url,
			'evidence': evidence,
			'recommendation': recommendation,
			'scanner': self.name,
			'level': self.level
		}

