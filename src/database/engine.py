"""
Motor de análisis de base de datos
"""
from typing import List, Dict, Any, Optional
from pathlib import Path

from .analyzers.sql_analyzer import SQLAnalyzer
from .analyzers.nosql_analyzer import NoSQLAnalyzer
from .analyzers.connection_analyzer import ConnectionAnalyzer
from .analyzers.injection_tester import InjectionTester
from .analyzers.config_analyzer import ConfigAnalyzer


class DatabaseAnalysisEngine:
	"""Motor principal de análisis de base de datos"""
	
	def __init__(self, check_connections: bool = True, test_injection: bool = True, analyze_config: bool = True):
		"""
		Inicializa el motor de análisis de base de datos
		
		Args:
			check_connections: Si se deben verificar conexiones
			test_injection: Si se deben probar inyecciones
			analyze_config: Si se debe analizar configuración
		"""
		self.check_connections = check_connections
		self.test_injection = test_injection
		self.analyze_config = analyze_config
		
		self.sql_analyzer = SQLAnalyzer()
		self.nosql_analyzer = NoSQLAnalyzer()
		self.connection_analyzer = ConnectionAnalyzer()
		self.injection_tester = InjectionTester()
		self.config_analyzer = ConfigAnalyzer()
	
	def analyze_code(self, file_path: str) -> List[Dict[str, Any]]:
		"""
		Analiza código fuente en busca de problemas de base de datos
		
		Args:
			file_path: Ruta al archivo a analizar
		
		Returns:
			Lista de problemas encontrados
		"""
		findings = []
		file_path_obj = Path(file_path)
		
		if not file_path_obj.exists():
			return findings
		
		try:
			with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
				source_code = f.read()
			
			# Analizar consultas SQL
			sql_findings = self.sql_analyzer.analyze_file(file_path, source_code)
			findings.extend(sql_findings)
			
			# Analizar consultas NoSQL
			nosql_findings = self.nosql_analyzer.analyze_file(file_path, source_code)
			findings.extend(nosql_findings)
			
			# Analizar conexiones
			if self.check_connections:
				connection_findings = self.connection_analyzer.analyze_file(file_path, source_code)
				findings.extend(connection_findings)
		
		except Exception:
			pass
		
		return findings
	
	def analyze_directory(self, directory: str) -> List[Dict[str, Any]]:
		"""
		Analiza todos los archivos en un directorio
		
		Args:
			directory: Directorio a analizar
		
		Returns:
			Lista de todos los problemas encontrados
		"""
		all_findings = []
		directory_path = Path(directory)
		
		if not directory_path.exists():
			return all_findings
		
		# Extensiones de archivos a analizar
		extensions = ['.py', '.js', '.java', '.php', '.rb', '.cs']
		
		# Encontrar todos los archivos
		files = []
		for ext in extensions:
			files.extend(directory_path.rglob(f"*{ext}"))
		
		# Analizar cada archivo
		for file_path in files:
			findings = self.analyze_code(str(file_path))
			all_findings.extend(findings)
		
		# Analizar archivos de configuración
		if self.analyze_config:
			config_files = self.config_analyzer.find_config_files(directory)
			for config_file in config_files:
				config_findings = self.config_analyzer.analyze_config_file(config_file)
				all_findings.extend(config_findings)
		
		return all_findings

