"""
Clase base para parsers de código
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from pathlib import Path


class BaseParser(ABC):
	"""Clase base abstracta para todos los parsers de código"""
	
	def __init__(self, file_path: str):
		"""
		Inicializa el parser
		
		Args:
			file_path: Ruta al archivo a analizar
		"""
		self.file_path = Path(file_path)
		self.ast: Optional[Any] = None
		self.source_code: str = ""
	
	@abstractmethod
	def parse(self) -> bool:
		"""
		Parsea el archivo y genera el AST
		
		Returns:
			True si el parseo fue exitoso
		"""
		pass
	
	@abstractmethod
	def get_functions(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las funciones del código
		
		Returns:
			Lista de diccionarios con información de funciones
		"""
		pass
	
	@abstractmethod
	def get_variables(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las variables del código
		
		Returns:
			Lista de diccionarios con información de variables
		"""
		pass
	
	@abstractmethod
	def get_string_literals(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todos los literales de string del código
		
		Returns:
			Lista de diccionarios con información de strings
		"""
		pass
	
	@abstractmethod
	def get_function_calls(self, function_name: str) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las llamadas a una función específica
		
		Args:
			function_name: Nombre de la función a buscar
		
		Returns:
			Lista de diccionarios con información de llamadas
		"""
		pass
	
	def read_source(self) -> str:
		"""
		Lee el código fuente del archivo
		
		Returns:
			Contenido del archivo como string
		"""
		if not self.source_code:
			with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
				self.source_code = f.read()
		return self.source_code
	
	def get_language(self) -> str:
		"""
		Obtiene el lenguaje de programación basado en la extensión
		
		Returns:
			Nombre del lenguaje
		"""
		ext = self.file_path.suffix.lower()
		ext_map = {
			'.py': 'python',
			'.js': 'javascript',
			'.ts': 'typescript',
			'.java': 'java',
			'.cpp': 'cpp',
			'.c': 'c',
			'.go': 'go',
			'.php': 'php',
			'.rb': 'ruby',
			'.cs': 'csharp'
		}
		return ext_map.get(ext, 'unknown')

