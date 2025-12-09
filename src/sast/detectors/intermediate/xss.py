"""
Detector de vulnerabilidades XSS (Cross-Site Scripting)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class XSSDetector(BaseDetector):
	"""Detecta vulnerabilidades XSS en código"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		self.dangerous_patterns = [
			(r'innerHTML\s*=', 'innerHTML assignment'),
			(r'\.html\s*\(', 'jQuery html() method'),
			(r'document\.write\s*\(', 'document.write()'),
			(r'eval\s*\(', 'eval() function'),
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades XSS
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Patrones de input del usuario
		user_input_patterns = [
			'request.get', 'request.POST', 'request.GET',
			'$_GET', '$_POST', '$_REQUEST', '$_COOKIE',
			'params', 'query', 'body'
		]
		
		# Buscar patrones peligrosos
		for pattern, description in self.dangerous_patterns:
			for line_num, line in enumerate(lines, 1):
				match = re.search(pattern, line, re.IGNORECASE)
				if match:
					# Verificar si hay input del usuario en la misma línea o cerca
					context = ' '.join(lines[max(0, line_num-3):line_num+3])
					uses_user_input = any(pat in context for pat in user_input_patterns)
					
					if uses_user_input:
						# Verificar si hay sanitización
						sanitization_patterns = ['escape', 'sanitize', 'encode', 'htmlspecialchars', 'htmlentities']
						has_sanitization = any(pat in context.lower() for pat in sanitization_patterns)
						
						if not has_sanitization:
							findings.append(self.create_finding(
								title="Potential XSS Vulnerability",
								description=f"{description} detectada con input del usuario sin sanitización adecuada.",
								severity=Severity.HIGH,
								line=line_num,
								col=match.start(),
								code_snippet=line.strip(),
								recommendation="Sanitiza y valida todos los inputs del usuario. Usa encoding apropiado para output."
							))
		
		# Buscar en templates/strings
		strings = parser.get_string_literals()
		for string_info in strings:
			value = string_info.get('value', '')
			# Buscar patrones XSS comunes en strings
			if re.search(r'<script|javascript:|onerror=|onclick=', value, re.IGNORECASE):
				findings.append(self.create_finding(
					title="Potential XSS in String Literal",
					description="Se encontró código JavaScript potencialmente peligroso en un literal de string.",
					severity=Severity.MEDIUM,
					line=string_info.get('line', 0),
					col=string_info.get('col', 0),
					code_snippet=f'"{value[:50]}..."',
					recommendation="Verifica que este string no sea construido con input del usuario sin sanitizar."
				))
		
		return findings

