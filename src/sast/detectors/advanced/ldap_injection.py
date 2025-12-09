"""
Detector de LDAP Injection
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class LDAPInjectionDetector(BaseDetector):
	"""Detecta vulnerabilidades de LDAP Injection"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones LDAP
		self.ldap_functions = [
			'ldap_search', 'ldap_query', 'ldap_bind',
			'ldap_connect', 'ldap_modify', 'ldap_add',
			'ldap_delete', 'ldap_compare',
			'LdapContext.search', 'DirContext.search',
			'ldap3.Connection.search'
		]
		
		# Caracteres peligrosos en LDAP
		self.ldap_dangerous_chars = ['(', ')', '*', '&', '|', '=', '!']
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de LDAP Injection"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones LDAP que usan input del usuario
		for func_name in self.ldap_functions:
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
						r'ldap_escape', r'escape_ldap', r'sanitize',
						r'ldap\.escape', r'LDAPEncoder', r'encode'
					]
					
					has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
					
					# Verificar si contiene caracteres peligrosos
					has_dangerous_chars = any(char in line for char in self.ldap_dangerous_chars)
					
					if not has_sanitization or has_dangerous_chars:
						findings.append(self.create_finding(
							title="🚨 LDAP Injection - Consulta LDAP con Input del Usuario",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {func_name} con input del usuario sin sanitización.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: ALTO - Permite manipulación de consultas LDAP\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden modificar consultas LDAP\n"
								f"• Acceso no autorizado a directorios\n"
								f"• Bypass de autenticación\n"
								f"• Exposición de información sensible\n"
								f"• Posible escalada de privilegios\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una consulta LDAP usa input del usuario:\n"
								f"  filter = f\"(cn={username})\"\n"
								f"  ldap_search(filter)\n"
								f"Un atacante podría enviar: admin)(&(password=*\n"
								f"Para modificar la consulta y obtener acceso\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Sanitiza input usando funciones de escape LDAP\n"
								f"2. Usa parámetros parametrizados cuando sea posible\n"
								f"3. Valida y restringe caracteres permitidos\n"
								f"4. Usa whitelist de caracteres\n"
								f"5. Implementa principio de menor privilegio en LDAP"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: ldap_search(f\"(cn={username})\")\n"
								"✅ BIEN:\n"
								"  from ldap3.utils.conv import escape_filter_chars\n"
								"  safe_username = escape_filter_chars(username)\n"
								"  ldap_search(f\"(cn={safe_username})\")\n\n"
								"O usa parámetros parametrizados de la librería LDAP."
							)
						))
		
		return findings


