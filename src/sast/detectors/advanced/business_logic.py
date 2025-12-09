"""
Detector de vulnerabilidades de lógica de negocio
"""
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class BusinessLogicDetector(BaseDetector):
	"""Detecta vulnerabilidades en la lógica de negocio"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades en la lógica de negocio
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar patrones de lógica de negocio vulnerable
		# 1. Verificación de permisos débil
		weak_auth_patterns = [
			'if user_id ==', 'if id ==', 'if userId ==',
			'if request.user.id ==', 'if current_user.id =='
		]
		
		# 2. Operaciones financieras sin validación
		financial_patterns = [
			'amount', 'balance', 'price', 'cost', 'payment', 'transfer'
		]
		
		# 3. Rate limiting ausente
		rate_limit_keywords = ['login', 'register', 'password', 'reset']
		
		functions = parser.get_functions()
		for func in functions:
			func_name = func.get('name', '').lower()
			func_body = func.get('body', '')
			func_line = func.get('line', 0)
			
			# Verificar autorización débil
			if any(pattern in func_body for pattern in weak_auth_patterns):
				# Verificar si hay validación adicional
				strong_auth_patterns = ['check_permission', 'has_role', 'is_authorized', 'verify']
				has_strong_auth = any(pattern in func_body for pattern in strong_auth_patterns)
				
				if not has_strong_auth:
					findings.append(self.create_finding(
						title="Weak Authorization Check",
						description=f"La función '{func_name}' verifica autorización solo comparando IDs, lo cual puede ser vulnerable a Broken Object Level Authorization.",
						severity=Severity.HIGH,
						line=func_line,
						col=0,
						code_snippet=func_name,
						recommendation="Implementa verificaciones de autorización robustas que validen permisos del usuario, no solo IDs."
					))
			
			# Verificar operaciones financieras
			if any(keyword in func_body.lower() for keyword in financial_patterns):
				# Buscar validaciones de límites o restricciones
				validation_patterns = ['validate', 'check', 'limit', 'max', 'min', 'range']
				has_validation = any(pattern in func_body.lower() for pattern in validation_patterns)
				
				if not has_validation:
					findings.append(self.create_finding(
						title="Missing Validation in Financial Operation",
						description=f"La función '{func_name}' parece manejar operaciones financieras sin validación adecuada de límites o restricciones.",
						severity=Severity.HIGH,
						line=func_line,
						col=0,
						code_snippet=func_name,
						recommendation="Implementa validaciones estrictas para operaciones financieras, incluyendo límites de cantidad y verificaciones de estado."
					))
			
			# Verificar rate limiting
			if any(keyword in func_name for keyword in rate_limit_keywords):
				rate_limit_patterns = ['rate_limit', 'throttle', 'cooldown', 'delay']
				has_rate_limit = any(pattern in func_body.lower() for pattern in rate_limit_patterns)
				
				if not has_rate_limit:
					findings.append(self.create_finding(
						title="Missing Rate Limiting",
						description=f"La función '{func_name}' maneja operaciones sensibles (login, registro, etc.) sin rate limiting, lo cual puede permitir ataques de fuerza bruta.",
						severity=Severity.MEDIUM,
						line=func_line,
						col=0,
						code_snippet=func_name,
						recommendation="Implementa rate limiting para prevenir ataques de fuerza bruta y abuso de funcionalidades sensibles."
					))
		
		return findings

