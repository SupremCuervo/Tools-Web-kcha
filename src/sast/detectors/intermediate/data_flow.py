"""
Detector de análisis de flujo de datos para detectar vulnerabilidades complejas
"""
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class DataFlowDetector(BaseDetector):
	"""Detecta vulnerabilidades mediante análisis de flujo de datos"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades mediante análisis de flujo de datos
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar patrones de flujo de datos peligrosos
		# Ejemplo: input del usuario -> query SQL sin sanitización
		user_input_patterns = [
			'request.get', 'request.POST', 'request.GET',
			'input(', 'raw_input', 'argv', 'sys.argv',
			'$_GET', '$_POST', '$_REQUEST', '$_COOKIE'
		]
		
		sql_patterns = [
			'execute', 'query', 'exec', 'executeQuery'
		]
		
		# Buscar funciones que reciben input del usuario
		functions = parser.get_functions()
		for func in functions:
			func_name = func.get('name', '')
			func_body = func.get('body', '')
			func_line = func.get('line', 0)
			
			# Verificar si la función usa input del usuario
			uses_user_input = any(pattern in func_body for pattern in user_input_patterns)
			uses_sql = any(pattern in func_body for pattern in sql_patterns)
			
			if uses_user_input and uses_sql:
				# Buscar si hay sanitización
				sanitization_patterns = ['escape', 'sanitize', 'validate', 'prepared', 'parameter']
				has_sanitization = any(pattern in func_body.lower() for pattern in sanitization_patterns)
				
				if not has_sanitization:
					findings.append(self.create_finding(
						title="Potential SQL Injection via Data Flow",
						description=f"La función '{func_name}' recibe input del usuario y lo usa en consultas SQL sin sanitización adecuada.",
						severity=Severity.HIGH,
						line=func_line,
						col=0,
						code_snippet=func_name,
						recommendation="Implementa validación y sanitización de todos los inputs del usuario antes de usarlos en consultas SQL."
					))
		
		return findings

