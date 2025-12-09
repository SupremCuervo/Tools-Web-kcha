"""
Motor SAST principal
"""
import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from .parsers.base import BaseParser
from .parsers.python_parser import PythonParser
from .parsers.javascript_parser import JavaScriptParser
from .parsers.java_parser import JavaParser
from .parsers.cpp_parser import CppParser
from .parsers.go_parser import GoParser
from .parsers.php_parser import PHPParser
from .parsers.ruby_parser import RubyParser
from .parsers.csharp_parser import CSharpParser
from .detectors.base import BaseDetector
from .detectors.basic.hardcoded_secrets import HardcodedSecretsDetector
from .detectors.basic.sql_injection import SQLInjectionDetector
from .detectors.basic.validation import ValidationDetector
from .detectors.intermediate.data_flow import DataFlowDetector
from .detectors.intermediate.xss import XSSDetector
from .detectors.intermediate.dependencies import DependenciesDetector
from .detectors.intermediate.ssrf import SSRFDetector
from .detectors.intermediate.path_traversal import PathTraversalDetector
from .detectors.intermediate.command_injection import CommandInjectionDetector
from .detectors.intermediate.xxe import XXEDetector
from .detectors.intermediate.csrf import CSRFDetector
from .detectors.advanced.business_logic import BusinessLogicDetector
from .detectors.advanced.complex_vulns import ComplexVulnsDetector
from .detectors.advanced.race_condition import RaceConditionDetector
from .detectors.advanced.crypto_weakness import CryptoWeaknessDetector
from .detectors.advanced.session_management import SessionManagementDetector
from .detectors.advanced.ldap_injection import LDAPInjectionDetector
from .detectors.advanced.xpath_injection import XPathInjectionDetector
from .detectors.advanced.template_injection import TemplateInjectionDetector
from .detectors.advanced.open_redirect import OpenRedirectDetector
from .detectors.advanced.mass_assignment import MassAssignmentDetector
from .detectors.advanced.insecure_deserialization import InsecureDeserializationDetector
from .detectors.advanced.file_upload import FileUploadDetector
from .detectors.advanced.logging_sensitive import LoggingSensitiveDetector
from .detectors.advanced.insecure_random import InsecureRandomDetector


class SASTEngine:
	"""Motor principal de análisis estático"""
	
	def __init__(self, analysis_level: str = "basic", parallel: bool = True):
		"""
		Inicializa el motor SAST
		
		Args:
			analysis_level: Nivel de análisis (basic, intermediate, advanced)
			parallel: Si se debe procesar en paralelo
		"""
		self.analysis_level = analysis_level
		self.parallel = parallel
		self.parsers = self._init_parsers()
		self.detectors = self._init_detectors()
	
	def _init_parsers(self) -> Dict[str, type]:
		"""Inicializa los parsers disponibles"""
		return {
			'python': PythonParser,
			'javascript': JavaScriptParser,
			'typescript': JavaScriptParser,  # Usa el mismo parser
			'java': JavaParser,
			'cpp': CppParser,
			'c': CppParser,  # Usa el mismo parser que C++
			'go': GoParser,
			'php': PHPParser,
			'ruby': RubyParser,
			'csharp': CSharpParser,
		}
	
	def _init_detectors(self) -> List[BaseDetector]:
		"""Inicializa los detectores según el nivel"""
		detectors = []
		
		# Detectores básicos (siempre incluidos)
		detectors.extend([
			HardcodedSecretsDetector(level="basic"),
			SQLInjectionDetector(level="basic"),
			ValidationDetector(level="basic"),
		])
		
		# Detectores intermedios
		if self.analysis_level in ("intermediate", "advanced"):
			detectors.extend([
				DataFlowDetector(level="intermediate"),
				XSSDetector(level="intermediate"),
				DependenciesDetector(level="intermediate"),
				SSRFDetector(level="intermediate"),
				PathTraversalDetector(level="intermediate"),
				CommandInjectionDetector(level="intermediate"),
				XXEDetector(level="intermediate"),
				CSRFDetector(level="intermediate"),
			])
		
		# Detectores avanzados
		if self.analysis_level == "advanced":
			detectors.extend([
				BusinessLogicDetector(level="advanced"),
				ComplexVulnsDetector(level="advanced"),
				RaceConditionDetector(level="advanced"),
				CryptoWeaknessDetector(level="advanced"),
				SessionManagementDetector(level="advanced"),
				LDAPInjectionDetector(level="advanced"),
				XPathInjectionDetector(level="advanced"),
				TemplateInjectionDetector(level="advanced"),
				OpenRedirectDetector(level="advanced"),
				MassAssignmentDetector(level="advanced"),
				InsecureDeserializationDetector(level="advanced"),
				FileUploadDetector(level="advanced"),
				LoggingSensitiveDetector(level="advanced"),
				InsecureRandomDetector(level="advanced"),
			])
		
		return detectors
	
	def analyze_file(self, file_path: str) -> List[Dict[str, Any]]:
		"""
		Analiza un archivo individual
		
		Args:
			file_path: Ruta al archivo a analizar
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		file_path = Path(file_path)
		
		if not file_path.exists():
			return []
		
		# Determinar el parser a usar
		language = self._detect_language(file_path)
		parser_class = self.parsers.get(language)
		
		if not parser_class:
			return []
		
		# Parsear el archivo
		parser = parser_class(str(file_path))
		if not parser.parse():
			return []
		
		# Ejecutar detectores
		all_findings = []
		for detector in self.detectors:
			try:
				findings = detector.detect(parser, str(file_path))
				# Agregar información del archivo a cada hallazgo
				for finding in findings:
					finding['file_path'] = str(file_path)
					finding['language'] = language
				all_findings.extend(findings)
			except Exception as e:
				# Continuar con otros detectores si uno falla
				continue
		
		return all_findings
	
	def analyze_directory(self, directory: str, extensions: Optional[List[str]] = None) -> List[Dict[str, Any]]:
		"""
		Analiza todos los archivos en un directorio
		
		Args:
			directory: Directorio a analizar
			extensions: Lista de extensiones a incluir (ej: ['.py', '.js'])
		
		Returns:
			Lista de todas las vulnerabilidades encontradas
		"""
		directory = Path(directory)
		if not directory.exists():
			return []
		
		# Extensiones por defecto según los parsers disponibles
		if extensions is None:
			extensions = ['.py', '.js', '.ts', '.java', '.cpp', '.cc', '.cxx', '.c', '.go', '.php', '.rb', '.cs']
		
		# Encontrar todos los archivos
		files = []
		for ext in extensions:
			files.extend(directory.rglob(f"*{ext}"))
		
		# Filtrar archivos comunes a ignorar
		files = [f for f in files if not self._should_ignore(f)]
		
		# Analizar archivos
		if self.parallel and len(files) > 1:
			return self._analyze_parallel(files)
		else:
			return self._analyze_sequential(files)
	
	def _analyze_parallel(self, files: List[Path]) -> List[Dict[str, Any]]:
		"""Analiza archivos en paralelo"""
		all_findings = []
		
		with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as executor:
			future_to_file = {
				executor.submit(self.analyze_file, str(f)): f
				for f in files
			}
			
			for future in as_completed(future_to_file):
				try:
					findings = future.result()
					all_findings.extend(findings)
				except Exception:
					# Continuar con otros archivos si uno falla
					continue
		
		return all_findings
	
	def _analyze_sequential(self, files: List[Path]) -> List[Dict[str, Any]]:
		"""Analiza archivos secuencialmente"""
		all_findings = []
		
		for file_path in files:
			try:
				findings = self.analyze_file(str(file_path))
				all_findings.extend(findings)
			except Exception:
				# Continuar con otros archivos si uno falla
				continue
		
		return all_findings
	
	def _detect_language(self, file_path: Path) -> str:
		"""Detecta el lenguaje de un archivo por su extensión"""
		ext = file_path.suffix.lower()
		ext_map = {
			'.py': 'python',
			'.js': 'javascript',
			'.ts': 'typescript',
			'.java': 'java',
			'.cpp': 'cpp',
			'.cc': 'cpp',
			'.cxx': 'cpp',
			'.c': 'c',
			'.go': 'go',
			'.php': 'php',
			'.rb': 'ruby',
			'.cs': 'csharp',
		}
		return ext_map.get(ext, 'unknown')
	
	def _should_ignore(self, file_path: Path) -> bool:
		"""Determina si un archivo debe ser ignorado"""
		# Ignorar archivos en directorios comunes
		ignore_dirs = {
			'__pycache__', '.git', '.svn', 'node_modules',
			'.venv', 'venv', 'env', '.env', 'dist', 'build'
		}
		
		for part in file_path.parts:
			if part in ignore_dirs:
				return True
		
		# Ignorar archivos ocultos
		if file_path.name.startswith('.'):
			return True
		
		return False

