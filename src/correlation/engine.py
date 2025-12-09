"""
Motor de correlación de resultados SAST y DAST
"""
from typing import List, Dict, Any
from enum import Enum


class Severity(Enum):
	"""Niveles de severidad"""
	CRITICAL = "critical"
	HIGH = "high"
	MEDIUM = "medium"
	LOW = "low"
	INFO = "info"


class CorrelationEngine:
	"""Correlaciona hallazgos de SAST y DAST"""
	
	def __init__(self):
		self.severity_weights = {
			'critical': 10,
			'high': 7,
			'medium': 4,
			'low': 2,
			'info': 1
		}
	
	def correlate(self, sast_findings: List[Dict[str, Any]], dast_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
		"""
		Correlaciona hallazgos de SAST y DAST
		
		Args:
			sast_findings: Hallazgos de análisis estático
			dast_findings: Hallazgos de análisis dinámico
		
		Returns:
			Lista de hallazgos correlacionados y priorizados
		"""
		correlated = []
		
		# Agregar todos los hallazgos SAST
		for finding in sast_findings:
			finding['source'] = 'SAST'
			finding['correlated'] = False
			correlated.append(finding)
		
		# Agregar todos los hallazgos DAST
		for finding in dast_findings:
			finding['source'] = 'DAST'
			finding['correlated'] = False
			correlated.append(finding)
		
		# Buscar correlaciones
		for sast_finding in sast_findings:
			for dast_finding in dast_findings:
				if self._are_related(sast_finding, dast_finding):
					# Crear hallazgo correlacionado
					correlated_finding = self._create_correlated_finding(sast_finding, dast_finding)
					correlated.append(correlated_finding)
					
					# Marcar como correlacionados
					for finding in correlated:
						if finding.get('source') == 'SAST' and finding.get('title') == sast_finding.get('title'):
							finding['correlated'] = True
						if finding.get('source') == 'DAST' and finding.get('url') == dast_finding.get('url'):
							finding['correlated'] = True
		
		# Priorizar hallazgos
		correlated = self._prioritize(correlated)
		
		return correlated
	
	def _are_related(self, sast_finding: Dict[str, Any], dast_finding: Dict[str, Any]) -> bool:
		"""
		Determina si dos hallazgos están relacionados
		
		Args:
			sast_finding: Hallazgo SAST
			dast_finding: Hallazgo DAST
		
		Returns:
			True si están relacionados
		"""
		# Verificar si son del mismo tipo de vulnerabilidad
		sast_title = sast_finding.get('title', '').lower()
		dast_title = dast_finding.get('title', '').lower()
		
		# Patrones de correlación
		correlation_patterns = [
			('sql injection', 'sql injection'),
			('xss', 'xss'),
			('hardcoded', 'exposed'),
			('secret', 'exposed'),
		]
		
		for pattern1, pattern2 in correlation_patterns:
			if pattern1 in sast_title and pattern2 in dast_title:
				return True
		
		return False
	
	def _create_correlated_finding(self, sast_finding: Dict[str, Any], dast_finding: Dict[str, Any]) -> Dict[str, Any]:
		"""
		Crea un hallazgo correlacionado
		
		Args:
			sast_finding: Hallazgo SAST
			dast_finding: Hallazgo DAST
		
		Returns:
			Hallazgo correlacionado
		"""
		# Determinar severidad (la más alta)
		sast_severity = sast_finding.get('severity', 'low')
		dast_severity = dast_finding.get('severity', 'low')
		
		severities = ['info', 'low', 'medium', 'high', 'critical']
		max_severity = max(
			severities.index(sast_severity),
			severities.index(dast_severity)
		)
		severity = severities[max_severity]
		
		# Si ambos confirman, subir severidad
		if sast_severity == dast_severity and sast_severity != 'info':
			if max_severity < len(severities) - 1:
				severity = severities[max_severity + 1]
		
		return {
			'title': f"Confirmed: {sast_finding.get('title', 'Vulnerability')}",
			'description': f"Esta vulnerabilidad fue detectada tanto en el código (SAST) como en la aplicación en ejecución (DAST), confirmando que es explotable.",
			'severity': severity,
			'source': 'CORRELATED',
			'correlated': True,
			'sast_finding': sast_finding,
			'dast_finding': dast_finding,
			'file_path': sast_finding.get('file_path', ''),
			'url': dast_finding.get('url', ''),
			'line': sast_finding.get('line', 0),
		}
	
	def _prioritize(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
		"""
		Prioriza hallazgos por severidad y correlación
		
		Args:
			findings: Lista de hallazgos
		
		Returns:
			Lista priorizada
		"""
		def get_priority(finding: Dict[str, Any]) -> int:
			severity = finding.get('severity', 'low')
			severity_weight = self.severity_weights.get(severity, 1)
			
			# Los hallazgos correlacionados tienen mayor prioridad
			if finding.get('correlated', False):
				severity_weight *= 2
			
			# Los hallazgos confirmados (correlacionados) tienen aún más prioridad
			if finding.get('source') == 'CORRELATED':
				severity_weight *= 3
			
			return severity_weight
		
		return sorted(findings, key=get_priority, reverse=True)

