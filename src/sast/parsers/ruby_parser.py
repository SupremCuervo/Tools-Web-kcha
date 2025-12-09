"""
Parser básico para código Ruby usando análisis de patrones
"""
import re
from typing import List, Dict, Any
from .base import BaseParser


class RubyParser(BaseParser):
	"""Parser básico para código Ruby"""
	
	def parse(self) -> bool:
		"""Parsea el archivo Ruby"""
		try:
			self.source_code = self.read_source()
			self.ast = self.source_code
			return True
		except Exception:
			return False
	
	def get_functions(self) -> List[Dict[str, Any]]:
		"""Obtiene métodos Ruby"""
		if not self.source_code:
			return []
		
		functions = []
		# Patrón para métodos Ruby: def nombre(...)
		pattern = r'def\s+(\w+)\s*(?:\([^)]*\))?'
		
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
		"""Obtiene variables Ruby"""
		if not self.source_code:
			return []
		
		variables = []
		# Variables Ruby: @nombre, @@nombre, $nombre
		pattern = r'[@$](\w+)\s*='
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			variables.append({
				'name': match.group(1),
				'type': 'mixed',
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return variables
	
	def get_string_literals(self) -> List[Dict[str, Any]]:
		"""Obtiene strings literales en Ruby"""
		if not self.source_code:
			return []
		
		strings = []
		# Strings Ruby: "..." o '...' o %q{...}
		pattern = r'["\']([^"\']*)["\']|%q\{([^}]*)\}'
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			value = match.group(1) or match.group(2) or ''
			strings.append({
				'value': value,
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return strings
	
	def get_function_calls(self, function_name: str) -> List[Dict[str, Any]]:
		"""Obtiene llamadas a una función específica"""
		if not self.source_code:
			return []
		
		calls = []
		pattern = rf'\b{re.escape(function_name)}\s*(?:\(|\.)'
		
		for match in re.finditer(pattern, self.source_code):
			line_num = self.source_code[:match.start()].count('\n') + 1
			calls.append({
				'function': function_name,
				'line': line_num,
				'col': match.start() - self.source_code.rfind('\n', 0, match.start()) - 1
			})
		
		return calls

