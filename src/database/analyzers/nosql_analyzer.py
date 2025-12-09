"""
Analizador de consultas NoSQL
"""
import re
from typing import List, Dict, Any


class NoSQLAnalyzer:
	"""Analiza consultas NoSQL en el código"""
	
	def __init__(self):
		# Patrones de consultas NoSQL peligrosas
		self.nosql_patterns = {
			'mongodb': [
				r'find\s*\(\s*\{[^}]*\$where',
				r'eval\s*\(',
				r'find\s*\(\s*[^)]*\.replace',
			],
			'couchdb': [
				r'\.query\s*\([^)]*function',
			],
		}
	
	def analyze_file(self, file_path: str, source_code: str) -> List[Dict[str, Any]]:
		"""
		Analiza un archivo en busca de consultas NoSQL
		
		Args:
			file_path: Ruta al archivo
			source_code: Código fuente
		
		Returns:
			Lista de consultas NoSQL encontradas con información
		"""
		findings = []
		lines = source_code.split('\n')
		
		# Buscar consultas NoSQL
		for db_type, patterns in self.nosql_patterns.items():
			for pattern in patterns:
				for line_num, line in enumerate(lines, 1):
					match = re.search(pattern, line, re.IGNORECASE)
					if match:
						findings.append({
							'file_path': file_path,
							'line': line_num,
							'col': match.start(),
							'query': line.strip(),
							'db_type': db_type,
							'risk': 'high',
							'description': f'Consulta {db_type} potencialmente vulnerable a NoSQL injection.'
						})
		
		return findings

