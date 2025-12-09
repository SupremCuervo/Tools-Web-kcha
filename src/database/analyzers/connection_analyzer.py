"""
Analizador de conexiones de base de datos
"""
import re
from typing import List, Dict, Any


class ConnectionAnalyzer:
	"""Analiza conexiones de base de datos en el código"""
	
	def __init__(self):
		# Patrones de conexiones inseguras
		self.connection_patterns = [
			(r'jdbc:mysql://[^:]+:\d+', 'MySQL connection'),
			(r'jdbc:postgresql://[^:]+:\d+', 'PostgreSQL connection'),
			(r'mongodb://[^:]+:\d+', 'MongoDB connection'),
			(r'mysql://[^:]+:\d+', 'MySQL connection'),
			(r'postgresql://[^:]+:\d+', 'PostgreSQL connection'),
		]
		
		# Patrones de credenciales hardcodeadas
		self.credential_patterns = [
			(r'password\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded password'),
			(r'user\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded username'),
		]
	
	def analyze_file(self, file_path: str, source_code: str) -> List[Dict[str, Any]]:
		"""
		Analiza un archivo en busca de conexiones inseguras
		
		Args:
			file_path: Ruta al archivo
			source_code: Código fuente
		
		Returns:
			Lista de problemas encontrados
		"""
		findings = []
		lines = source_code.split('\n')
		
		# Buscar conexiones sin SSL
		for line_num, line in enumerate(lines, 1):
			# Buscar strings de conexión
			for pattern, conn_type in self.connection_patterns:
				match = re.search(pattern, line, re.IGNORECASE)
				if match:
					connection_string = match.group(0)
					
					# Verificar si usa SSL/TLS
					if 'ssl=true' not in line.lower() and 'sslmode=require' not in line.lower():
						findings.append({
							'file_path': file_path,
							'line': line_num,
							'col': match.start(),
							'type': 'insecure_connection',
							'connection_type': conn_type,
							'risk': 'high',
							'description': f'Conexión {conn_type} sin SSL/TLS habilitado.',
							'code_snippet': line.strip()
						})
			
			# Buscar credenciales hardcodeadas
			for pattern, cred_type in self.credential_patterns:
				match = re.search(pattern, line, re.IGNORECASE)
				if match:
					findings.append({
						'file_path': file_path,
						'line': line_num,
						'col': match.start(),
						'type': 'hardcoded_credentials',
						'credential_type': cred_type,
						'risk': 'critical',
						'description': f'{cred_type} hardcodeado en el código.',
						'code_snippet': line.strip()
					})
		
		return findings

