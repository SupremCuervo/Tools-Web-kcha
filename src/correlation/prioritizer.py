"""
Sistema de priorización de vulnerabilidades
"""
from typing import List, Dict, Any
from .engine import Severity


class Prioritizer:
	"""Prioriza vulnerabilidades según múltiples factores"""
	
	def __init__(self):
		self.severity_scores = {
			'critical': 100,
			'high': 70,
			'medium': 40,
			'low': 20,
			'info': 10
		}
	
	def prioritize(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
		"""
		Prioriza hallazgos según múltiples factores
		
		Args:
			findings: Lista de hallazgos
		
		Returns:
			Lista priorizada
		"""
		# Calcular score para cada hallazgo
		for finding in findings:
			finding['priority_score'] = self._calculate_score(finding)
		
		# Ordenar por score
		return sorted(findings, key=lambda x: x.get('priority_score', 0), reverse=True)
	
	def _calculate_score(self, finding: Dict[str, Any]) -> int:
		"""
		Calcula un score de prioridad para un hallazgo
		
		Args:
			finding: Hallazgo a evaluar
		
		Returns:
			Score de prioridad
		"""
		score = 0
		
		# Score base por severidad
		severity = finding.get('severity', 'low')
		score += self.severity_scores.get(severity, 0)
		
		# Bonus por correlación
		if finding.get('correlated', False):
			score += 30
		
		# Bonus si está confirmado (SAST + DAST)
		if finding.get('source') == 'CORRELATED':
			score += 50
		
		# Penalización si es solo informativo
		if severity == 'info':
			score -= 5
		
		return max(0, score)  # No permitir scores negativos

