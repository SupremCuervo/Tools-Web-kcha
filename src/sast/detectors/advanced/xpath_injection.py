"""
Detector de XPath Injection
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class XPathInjectionDetector(BaseDetector):
	"""Detecta vulnerabilidades de XPath Injection"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones XPath
		self.xpath_functions = [
			'xpath', 'evaluate', 'selectNodes', 'selectSingleNode',
			'XPathExpression', 'XPathEvaluator', 'xml.xpath',
			'lxml.etree.XPath', 'xml.etree.ElementTree'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de XPath Injection"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones XPath que usan input del usuario
		for func_name in self.xpath_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si usa input del usuario
				user_input_patterns = [
					r'request\.', r'input\(', r'argv', r'\$_GET', r'\$_POST',
					r'req\.', r'params\.', r'query\.', r'body\.', r'form\.'
				]
				
				has_user_input = any(re.search(pattern, line, re.IGNORECASE) for pattern in user_input_patterns)
				
				if has_user_input:
					# Verificar si hay sanitización
					has_sanitization = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 5)
					context = '\n'.join(lines[start_line:end_line])
					
					sanitization_patterns = [
						r'sanitize', r'escape', r'validate',
						r'XPathEscaper', r'encode'
					]
					
					has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
					
					# Verificar si contiene caracteres peligrosos de XPath
					xpath_dangerous = ["'", '"', 'or', 'and', '=', '|', '/', '//', '[', ']']
					has_dangerous = any(char in line.lower() for char in xpath_dangerous)
					
					if not has_sanitization or has_dangerous:
						findings.append(self.create_finding(
							title="🚨 XPath Injection - Consulta XPath con Input del Usuario",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {func_name} con input del usuario sin sanitización.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: ALTO - Permite manipulación de consultas XPath\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden modificar consultas XPath\n"
								f"• Acceso no autorizado a datos XML\n"
								f"• Bypass de autenticación\n"
								f"• Exposición de información sensible\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una consulta XPath usa input del usuario:\n"
								f"  xpath = f\"//user[@name='{username}']\"\n"
								f"Un atacante podría enviar: admin' or '1'='1\n"
								f"Para modificar la consulta y obtener acceso\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Sanitiza input escapando comillas y caracteres especiales\n"
								f"2. Usa parámetros cuando sea posible\n"
								f"3. Valida y restringe caracteres permitidos\n"
								f"4. Prefiere usar APIs de base de datos en lugar de XPath cuando sea posible"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation="Sanitiza input escapando comillas y caracteres especiales antes de usarlo en consultas XPath."
						))
		
		return findings


