"""
Parser básico para código Java usando análisis de patrones
"""
import re
from typing import List, Dict, Any
from .base import BaseParser


class JavaParser(BaseParser):
	"""Parser básico para código Java"""
	
	def parse(self) -> bool:
		"""
		Parsea el archivo Java (análisis básico de patrones)
		
		Returns:
			True si el archivo se puede leer
		"""
		try:
			self.source_code = self.read_source()
			self.ast = self.source_code  # Guardamos el código como "AST"
			return True
		except Exception:
			return False
	
	def get_functions(self) -> List[Dict[str, Any]]:
		"""Obtiene funciones Java usando regex"""
		if not self.source_code:
			return []
		
		functions = []
		# Patrón para métodos Java
		pattern = r'(?:public|private|protected)?\s*(?:static)?\s*\w+\s+(\w+)\s*\([^)]*\)\s*\{'
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			functions.append({
				'name': match.group(1),
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1,
				'args': [],
				'decorators': []
			})
		
		return functions
	
	def get_variables(self) -> List[Dict[str, Any]]:
		"""Obtiene variables Java usando regex"""
		if not self.source_code:
			return []
		
		variables = []
		# Patrón para declaraciones de variables
		pattern = r'(?:public|private|protected|static)?\s*(\w+)\s+(\w+)\s*[=;]'
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			variables.append({
				'name': match.group(2),
				'type': match.group(1),
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return variables
	
	def get_string_literals(self) -> List[Dict[str, Any]]:
		"""Obtiene strings literales en Java"""
		if not self.source_code:
			return []
		
		strings = []
		# Patrón para strings Java (tanto " como ')
		pattern = r'["\']([^"\']*)["\']'
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			strings.append({
				'value': match.group(1),
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return strings
	
	def get_function_calls(self, function_name: str) -> List[Dict[str, Any]]:
		"""Obtiene llamadas a una función específica"""
		if not self.source_code:
			return []
		
		calls = []
		# Patrón para llamadas de función
		pattern = rf'\b{re.escape(function_name)}\s*\('
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			calls.append({
				'function': function_name,
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return calls

