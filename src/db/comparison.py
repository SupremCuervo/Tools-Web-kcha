"""
Comparación entre escaneos
"""
from typing import List, Dict, Any, Optional
from .models import Database


class ScanComparison:
	"""Compara resultados entre escaneos"""
	
	def __init__(self, db: Database):
		"""
		Inicializa el comparador
		
		Args:
			db: Instancia de la base de datos
		"""
		self.db = db
	
	def compare(self, scan_id1: int, scan_id2: int) -> Dict[str, Any]:
		"""
		Compara dos escaneos
		
		Args:
			scan_id1: ID del primer escaneo
			scan_id2: ID del segundo escaneo
		
		Returns:
			Dict con comparación
		"""
		scan1 = self.db.get_scan(scan_id1)
		scan2 = self.db.get_scan(scan_id2)
		
		if not scan1 or not scan2:
			return {}
		
		findings1 = {self._finding_key(f): f for f in scan1['findings']}
		findings2 = {self._finding_key(f): f for f in scan2['findings']}
		
		# Hallazgos nuevos
		new_findings = [f for key, f in findings2.items() if key not in findings1]
		
		# Hallazgos resueltos
		resolved_findings = [f for key, f in findings1.items() if key not in findings2]
		
		# Hallazgos persistentes
		persistent_findings = [f for key, f in findings1.items() if key in findings2]
		
		return {
			'scan1': scan1,
			'scan2': scan2,
			'new_findings': new_findings,
			'resolved_findings': resolved_findings,
			'persistent_findings': persistent_findings,
			'new_count': len(new_findings),
			'resolved_count': len(resolved_findings),
			'persistent_count': len(persistent_findings)
		}
	
	def _finding_key(self, finding: Dict[str, Any]) -> str:
		"""
		Genera una clave única para un hallazgo
		
		Args:
			finding: Hallazgo
		
		Returns:
			Clave única
		"""
		return f"{finding.get('title', '')}:{finding.get('file_path', finding.get('url', ''))}:{finding.get('line', 0)}"

