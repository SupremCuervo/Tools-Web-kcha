"""
Detector de falta de validación de inputs
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class ValidationDetector(BaseDetector):
	"""Detecta falta de validación de inputs"""
	
	def __init__(self, level: str = "basic"):
		super().__init__(level)
		# Funciones que reciben inputs del usuario
		self.input_functions = [
			'input', 'raw_input', 'getParameter', 'getQueryString',
			'request.GET', 'request.POST', 'request.args', 'request.form',
			'req.query', 'req.body', 'req.params'
		]
		
		# Funciones de validación comunes
		self.validation_functions = [
			'validate', 'sanitize', 'escape', 'filter', 'check',
			'is_valid', 'validate_input', 'sanitize_input'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta falta de validación de inputs
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar uso de funciones de input
		input_calls = []
		for func_name in self.input_functions:
			calls = parser.get_function_calls(func_name)
			input_calls.extend(calls)
		
		# Para cada llamada a input, verificar si hay validación cercana
		for input_call in input_calls:
			line_num = input_call.get('line', 0)
			if line_num == 0:
				continue
			
			# Buscar validación en las siguientes 5 líneas
			has_validation = False
			start_line = max(0, line_num - 1)
			end_line = min(len(lines), line_num + 5)
			
			context = '\n'.join(lines[start_line:end_line])
			
			for val_func in self.validation_functions:
				if val_func in context.lower():
					has_validation = True
					break
			
			# También buscar patrones de validación comunes
			validation_patterns = [
				r'if\s+.*is.*none',
				r'if\s+.*==\s*["\']',
				r'assert\s+',
				r'raise\s+ValueError',
				r'raise\s+TypeError',
			]
			
			for pattern in validation_patterns:
				if re.search(pattern, context, re.IGNORECASE):
					has_validation = True
					break
			
			if not has_validation:
				func_name = input_call.get('name', 'input function')
				findings.append(self.create_finding(
					title="Missing Input Validation",
					description=f"Se detectó uso de {func_name} sin validación aparente en las líneas siguientes.",
					severity=Severity.MEDIUM,
					line=line_num,
					col=input_call.get('col', 0),
					code_snippet=lines[line_num - 1].strip() if line_num <= len(lines) else "",
					recommendation="Valida y sanitiza todos los inputs del usuario antes de procesarlos."
				))
		
		return findings

