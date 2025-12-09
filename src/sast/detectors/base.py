"""
Clase base para detectores de vulnerabilidades
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from enum import Enum


class Severity(Enum):
	"""Niveles de severidad de vulnerabilidades"""
	CRITICAL = "critical"
	HIGH = "high"
	MEDIUM = "medium"
	LOW = "low"
	INFO = "info"


class BaseDetector(ABC):
	"""Clase base abstracta para todos los detectores"""
	
	def __init__(self, level: str = "basic"):
		"""
		Inicializa el detector
		
		Args:
			level: Nivel de análisis (basic, intermediate, advanced)
		"""
		self.level = level
		self.name = self.__class__.__name__
	
	@abstractmethod
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades en el código parseado
		
		Args:
			parser: Instancia del parser con el código parseado
			file_path: Ruta al archivo analizado
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		pass
	
	def create_finding(
		self,
		title: str,
		description: str,
		severity: Severity,
		line: int,
		col: int = 0,
		code_snippet: Optional[str] = None,
		recommendation: Optional[str] = None
	) -> Dict[str, Any]:
		"""
		Crea un hallazgo de vulnerabilidad estandarizado
		
		Args:
			title: Título de la vulnerabilidad
			description: Descripción detallada
			severity: Nivel de severidad
			line: Línea donde se encontró
			col: Columna donde se encontró
			code_snippet: Fragmento de código relevante
			recommendation: Recomendación para corregir
		
		Returns:
			Dict con el hallazgo
		"""
		return {
			'title': title,
			'description': description,
			'severity': severity.value,
			'line': line,
			'col': col,
			'code_snippet': code_snippet,
			'recommendation': recommendation,
			'detector': self.name,
			'level': self.level
		}

