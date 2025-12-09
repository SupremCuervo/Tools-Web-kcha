"""
Exportación a JSON
"""
import json
from typing import List, Dict, Any
from pathlib import Path
from datetime import datetime


class JSONExporter:
	"""Exporta resultados a formato JSON"""
	
	def export(self, findings: List[Dict[str, Any]], output_path: str) -> bool:
		"""
		Exporta hallazgos a un archivo JSON
		
		Args:
			findings: Lista de hallazgos
			output_path: Ruta del archivo JSON a crear
		
		Returns:
			True si se exportó correctamente
		"""
		try:
			output = {
				'scan_date': datetime.now().isoformat(),
				'total_findings': len(findings),
				'findings': findings,
				'summary': self._generate_summary(findings)
			}
			
			output_path_obj = Path(output_path)
			output_path_obj.parent.mkdir(parents=True, exist_ok=True)
			
			with open(output_path, 'w', encoding='utf-8') as f:
				json.dump(output, f, indent=2, ensure_ascii=False)
			
			return True
		
		except Exception:
			return False
	
	def _generate_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
		"""
		Genera un resumen de los hallazgos
		
		Args:
			findings: Lista de hallazgos
		
		Returns:
			Dict con resumen
		"""
		summary = {
			'by_severity': {},
			'by_source': {},
			'correlated': 0
		}
		
		for finding in findings:
			severity = finding.get('severity', 'info')
			source = finding.get('source', 'unknown')
			
			summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
			summary['by_source'][source] = summary['by_source'].get(source, 0) + 1
			
			if finding.get('correlated', False):
				summary['correlated'] += 1
		
		return summary

