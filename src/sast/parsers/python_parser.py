"""
Parser para código Python usando AST nativo
"""
import ast
from typing import List, Dict, Any
from .base import BaseParser


class PythonParser(BaseParser):
	"""Parser para código Python"""
	
	def parse(self) -> bool:
		"""
		Parsea el archivo Python y genera el AST
		
		Returns:
			True si el parseo fue exitoso
		"""
		try:
			source = self.read_source()
			self.ast = ast.parse(source, filename=str(self.file_path))
			return True
		except SyntaxError:
			return False
		except Exception:
			return False
	
	def get_functions(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las funciones del código Python
		
		Returns:
			Lista de diccionarios con información de funciones
		"""
		if not self.ast:
			return []
		
		functions = []
		
		for node in ast.walk(self.ast):
			if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
				functions.append({
					'name': node.name,
					'line': node.lineno,
					'col': node.col_offset,
					'args': [arg.arg for arg in node.args.args],
					'decorators': [ast.unparse(d) if hasattr(ast, 'unparse') else d.id for d in node.decorator_list if isinstance(d, ast.Name)]
				})
		
		return functions
	
	def get_variables(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las variables del código Python
		
		Returns:
			Lista de diccionarios con información de variables
		"""
		if not self.ast:
			return []
		
		variables = []
		
		for node in ast.walk(self.ast):
			if isinstance(node, ast.Assign):
				for target in node.targets:
					if isinstance(target, ast.Name):
						variables.append({
							'name': target.id,
							'line': node.lineno,
							'col': target.col_offset,
							'value': self._get_node_value(node.value)
						})
		
		return variables
	
	def get_string_literals(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todos los literales de string del código Python
		
		Returns:
			Lista de diccionarios con información de strings
		"""
		if not self.ast:
			return []
		
		strings = []
		
		for node in ast.walk(self.ast):
			if isinstance(node, ast.Str):
				strings.append({
					'value': node.s,
					'line': node.lineno,
					'col': node.col_offset
				})
			elif isinstance(node, ast.Constant) and isinstance(node.value, str):
				strings.append({
					'value': node.value,
					'line': node.lineno,
					'col': node.col_offset
				})
		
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
		
		for node in ast.walk(self.ast):
			if isinstance(node, ast.Call):
				func_name = self._get_function_name(node.func)
				if func_name == function_name:
					calls.append({
						'name': func_name,
						'line': node.lineno,
						'col': node.col_offset,
						'args': [self._get_node_value(arg) for arg in node.args]
					})
		
		return calls
	
	def _get_function_name(self, node: ast.AST) -> str:
		"""Obtiene el nombre de una función desde un nodo AST"""
		if isinstance(node, ast.Name):
			return node.id
		elif isinstance(node, ast.Attribute):
			return node.attr
		elif isinstance(node, ast.Call):
			return self._get_function_name(node.func)
		return ""
	
	def _get_node_value(self, node: ast.AST) -> Any:
		"""Obtiene el valor de un nodo AST si es constante"""
		if isinstance(node, ast.Str):
			return node.s
		elif isinstance(node, ast.Constant):
			return node.value
		elif isinstance(node, ast.Num):
			return node.n
		elif isinstance(node, ast.NameConstant):
			return node.value
		elif isinstance(node, ast.Name):
			return f"<variable:{node.id}>"
		else:
			return "<complex>"

