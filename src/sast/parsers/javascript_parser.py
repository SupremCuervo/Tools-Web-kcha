"""
Parser para código JavaScript usando esprima
"""
import json
from typing import List, Dict, Any, Optional
from .base import BaseParser

try:
	import esprima
	ESPRIMA_AVAILABLE = True
except ImportError:
	ESPRIMA_AVAILABLE = False


class JavaScriptParser(BaseParser):
	"""Parser para código JavaScript"""
	
	def parse(self) -> bool:
		"""
		Parsea el archivo JavaScript y genera el AST
		
		Returns:
			True si el parseo fue exitoso
		"""
		if not ESPRIMA_AVAILABLE:
			return False
		
		try:
			source = self.read_source()
			self.ast = esprima.parseScript(source, loc=True, tolerant=True)
			return True
		except Exception:
			return False
	
	def get_functions(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las funciones del código JavaScript
		
		Returns:
			Lista de diccionarios con información de funciones
		"""
		if not self.ast:
			return []
		
		functions = []
		self._extract_functions(self.ast.body, functions)
		return functions
	
	def get_variables(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las variables del código JavaScript
		
		Returns:
			Lista de diccionarios con información de variables
		"""
		if not self.ast:
			return []
		
		variables = []
		self._extract_variables(self.ast.body, variables)
		return variables
	
	def get_string_literals(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todos los literales de string del código JavaScript
		
		Returns:
			Lista de diccionarios con información de strings
		"""
		if not self.ast:
			return []
		
		strings = []
		self._extract_strings(self.ast, strings)
		return strings
	
	def get_function_calls(self, function_name: str) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las llamadas a una función específica
		
		Args:
			function_name: Nombre de la función a buscar
		
		Returns:
			Lista de diccionarios con información de llamadas
		"""
		if not self.ast:
			return []
		
		calls = []
		self._extract_function_calls(self.ast, function_name, calls)
		return calls
	
	def _extract_functions(self, nodes: List, functions: List[Dict[str, Any]]) -> None:
		"""Extrae funciones recursivamente del AST"""
		for node in nodes:
			if node.type == 'FunctionDeclaration':
				functions.append({
					'name': node.id.name if node.id else '<anonymous>',
					'line': node.loc.start.line,
					'col': node.loc.start.column,
					'args': [param.name for param in node.params]
				})
			elif node.type == 'FunctionExpression' and hasattr(node, 'id') and node.id:
				functions.append({
					'name': node.id.name,
					'line': node.loc.start.line,
					'col': node.loc.start.column,
					'args': [param.name for param in node.params]
				})
			
			# Recursión en propiedades del nodo
			for key, value in node.__dict__.items():
				if isinstance(value, list):
					self._extract_functions(value, functions)
				elif isinstance(value, dict) and 'type' in value:
					self._extract_functions([value], functions)
	
	def _extract_variables(self, nodes: List, variables: List[Dict[str, Any]]) -> None:
		"""Extrae variables recursivamente del AST"""
		for node in nodes:
			if node.type in ('VariableDeclaration', 'VariableDeclarator'):
				declarations = node.declarations if hasattr(node, 'declarations') else [node]
				for decl in declarations:
					if hasattr(decl, 'id'):
						var_name = decl.id.name if hasattr(decl.id, 'name') else str(decl.id)
						variables.append({
							'name': var_name,
							'line': decl.loc.start.line if hasattr(decl, 'loc') else 0,
							'col': decl.loc.start.column if hasattr(decl, 'loc') else 0,
							'value': self._get_node_value(decl.init) if hasattr(decl, 'init') and decl.init else None
						})
			
			# Recursión
			for key, value in node.__dict__.items():
				if isinstance(value, list):
					self._extract_variables(value, variables)
				elif isinstance(value, dict) and 'type' in value:
					self._extract_variables([value], variables)
	
	def _extract_strings(self, node: Any, strings: List[Dict[str, Any]]) -> None:
		"""Extrae strings recursivamente del AST"""
		if isinstance(node, dict):
			if node.get('type') == 'Literal' and isinstance(node.get('value'), str):
				strings.append({
					'value': node['value'],
					'line': node.get('loc', {}).get('start', {}).get('line', 0),
					'col': node.get('loc', {}).get('start', {}).get('column', 0)
				})
			
			for value in node.values():
				if isinstance(value, (dict, list)):
					self._extract_strings(value, strings)
		elif isinstance(node, list):
			for item in node:
				self._extract_strings(item, strings)
	
	def _extract_function_calls(self, node: Any, function_name: str, calls: List[Dict[str, Any]]) -> None:
		"""Extrae llamadas a funciones específicas recursivamente"""
		if isinstance(node, dict):
			if node.get('type') == 'CallExpression':
				callee = node.get('callee', {})
				call_name = self._get_call_name(callee)
				if call_name == function_name:
					calls.append({
						'name': call_name,
						'line': node.get('loc', {}).get('start', {}).get('line', 0),
						'col': node.get('loc', {}).get('start', {}).get('column', 0),
						'args': [self._get_node_value(arg) for arg in node.get('arguments', [])]
					})
			
			for value in node.values():
				if isinstance(value, (dict, list)):
					self._extract_function_calls(value, function_name, calls)
		elif isinstance(node, list):
			for item in node:
				self._extract_function_calls(item, function_name, calls)
	
	def _get_call_name(self, callee: Dict) -> str:
		"""Obtiene el nombre de una función desde un nodo de llamada"""
		if callee.get('type') == 'Identifier':
			return callee.get('name', '')
		elif callee.get('type') == 'MemberExpression':
			prop = callee.get('property', {})
			return prop.get('name', '') if prop.get('type') == 'Identifier' else ''
		return ''
	
	def _get_node_value(self, node: Dict) -> Any:
		"""Obtiene el valor de un nodo si es literal"""
		if node.get('type') == 'Literal':
			return node.get('value')
		elif node.get('type') == 'Identifier':
			return f"<variable:{node.get('name', '')}>"
		return "<complex>"

