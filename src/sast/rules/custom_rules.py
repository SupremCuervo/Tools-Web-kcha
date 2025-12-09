"""
Sistema de reglas personalizadas
"""
import re
from typing import List, Dict, Any
from ..detectors.base import BaseDetector, Severity
from .manager import RulesManager


class CustomRuleDetector(BaseDetector):
	"""Detector que usa reglas personalizadas"""
	
	def __init__(self, rule: Dict[str, Any], level: str = "basic"):
		"""
		Inicializa el detector con una regla personalizada
		
		Args:
			rule: Dict con la definición de la regla
			level: Nivel de análisis
		"""
		super().__init__(level)
		self.rule = rule
		self.name = rule.get('name', 'CustomRule')
		self.pattern = rule.get('pattern', '')
		self.severity = Severity[rule.get('severity', 'MEDIUM').upper()]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades usando la regla personalizada
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar el patrón en el código
		for line_num, line in enumerate(lines, 1):
			match = re.search(self.pattern, line, re.IGNORECASE)
			if match:
				findings.append(self.create_finding(
					title=self.rule.get('title', 'Custom Rule Violation'),
					description=self.rule.get('description', 'Se encontró una violación de regla personalizada.'),
					severity=self.severity,
					line=line_num,
					col=match.start(),
					code_snippet=line.strip(),
					recommendation=self.rule.get('recommendation', 'Revisa y corrige según la regla personalizada.')
				))
		
		return findings

