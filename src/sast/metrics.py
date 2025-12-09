"""
Métricas de calidad de código
"""
from typing import Dict, Any, List
from pathlib import Path


class CodeMetrics:
	"""Calcula métricas de calidad de código"""
	
	@staticmethod
	def calculate_complexity(parser: Any) -> int:
		"""
		Calcula la complejidad ciclomática básica
		
		Args:
			parser: Instancia del parser
		
		Returns:
			Complejidad ciclomática
		"""
		# Implementación básica: contar estructuras de control
		source = parser.read_source()
		complexity = 1  # Base
		
		# Contar estructuras de control
		control_keywords = [
			'if', 'elif', 'else', 'for', 'while',
			'try', 'except', 'finally', 'with',
			'and', 'or', 'case', 'switch'
		]
		
		for keyword in control_keywords:
			complexity += source.lower().count(f' {keyword} ')
		
		return complexity
	
	@staticmethod
	def count_lines(file_path: str) -> Dict[str, int]:
		"""
		Cuenta líneas de código, comentarios y en blanco
		
		Args:
			file_path: Ruta al archivo
		
		Returns:
			Dict con conteos
		"""
		file_path = Path(file_path)
		if not file_path.exists():
			return {'total': 0, 'code': 0, 'comments': 0, 'blank': 0}
		
		with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
			lines = f.readlines()
		
		total = len(lines)
		code = 0
		comments = 0
		blank = 0
		
		for line in lines:
			stripped = line.strip()
			if not stripped:
				blank += 1
			elif stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('/*'):
				comments += 1
			else:
				code += 1
		
		return {
			'total': total,
			'code': code,
			'comments': comments,
			'blank': blank
		}
	
	@staticmethod
	def get_file_metrics(file_path: str, parser: Any) -> Dict[str, Any]:
		"""
		Obtiene todas las métricas de un archivo
		
		Args:
			file_path: Ruta al archivo
			parser: Instancia del parser
		
		Returns:
			Dict con todas las métricas
		"""
		functions = parser.get_functions()
		variables = parser.get_variables()
		complexity = CodeMetrics.calculate_complexity(parser)
		lines = CodeMetrics.count_lines(file_path)
		
		return {
			'file_path': file_path,
			'functions_count': len(functions),
			'variables_count': len(variables),
			'cyclomatic_complexity': complexity,
			'lines': lines,
			'functions': functions[:10]  # Primeras 10 funciones
		}

