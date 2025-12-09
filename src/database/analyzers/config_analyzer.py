"""
Analizador de configuración de base de datos
"""
import re
from typing import List, Dict, Any
from pathlib import Path


class ConfigAnalyzer:
	"""Analiza configuración de base de datos"""
	
	def __init__(self):
		# Archivos de configuración comunes
		self.config_files = [
			'config.ini',
			'config.yaml',
			'config.yml',
			'config.json',
			'.env',
			'database.yml',
			'settings.py',
			'application.properties',
		]
	
	def analyze_config_file(self, file_path: str) -> List[Dict[str, Any]]:
		"""
		Analiza un archivo de configuración
		
		Args:
			file_path: Ruta al archivo de configuración
		
		Returns:
			Lista de problemas encontrados
		"""
		findings = []
		file_path_obj = Path(file_path)
		
		if not file_path_obj.exists():
			return findings
		
		try:
			with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
				content = f.read()
			
			lines = content.split('\n')
			
			# Buscar configuraciones inseguras
			for line_num, line in enumerate(lines, 1):
				# Verificar permisos excesivos
				if re.search(r'grant\s+all', line, re.IGNORECASE):
					findings.append({
						'file_path': file_path,
						'line': line_num,
						'type': 'excessive_permissions',
						'risk': 'high',
						'description': 'Se otorgan permisos excesivos a la base de datos.',
						'code_snippet': line.strip()
					})
				
				# Verificar conexiones sin autenticación
				if re.search(r'auth\s*=\s*false', line, re.IGNORECASE):
					findings.append({
						'file_path': file_path,
						'line': line_num,
						'type': 'no_authentication',
						'risk': 'critical',
						'description': 'La base de datos está configurada sin autenticación.',
						'code_snippet': line.strip()
					})
				
				# Verificar SSL deshabilitado
				if re.search(r'ssl\s*=\s*false', line, re.IGNORECASE):
					findings.append({
						'file_path': file_path,
						'line': line_num,
						'type': 'ssl_disabled',
						'risk': 'high',
						'description': 'SSL/TLS está deshabilitado en la configuración de la base de datos.',
						'code_snippet': line.strip()
					})
		
		except Exception:
			pass
		
		return findings
	
	def find_config_files(self, directory: str) -> List[str]:
		"""
		Encuentra archivos de configuración en un directorio
		
		Args:
			directory: Directorio a buscar
		
		Returns:
			Lista de rutas a archivos de configuración
		"""
		config_files = []
		directory_path = Path(directory)
		
		if not directory_path.exists():
			return config_files
		
		for config_file in self.config_files:
			for file_path in directory_path.rglob(config_file):
				if file_path.is_file():
					config_files.append(str(file_path))
		
		return config_files

