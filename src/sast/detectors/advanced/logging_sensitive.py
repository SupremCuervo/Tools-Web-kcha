"""
Detector de Logging de Información Sensible
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class LoggingSensitiveDetector(BaseDetector):
	"""Detecta logging de información sensible"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de logging
		self.logging_functions = [
			'log', 'logger', 'print', 'console.log', 'console.error',
			'logging.info', 'logging.debug', 'logging.error',
			'Log.d', 'Log.i', 'Log.e', 'System.out.println',
			'error_log', 'syslog', 'writelog'
		]
		
		# Patrones de información sensible
		self.sensitive_patterns = [
			(r'password', 'Contraseñas'),
			(r'passwd', 'Contraseñas'),
			(r'secret', 'Secretos'),
			(r'api[_-]?key', 'API Keys'),
			(r'token', 'Tokens'),
			(r'credit[_-]?card', 'Tarjetas de crédito'),
			(r'card[_-]?number', 'Números de tarjeta'),
			(r'ssn', 'Números de seguridad social'),
			(r'social[_-]?security', 'Números de seguridad social'),
			(r'private[_-]?key', 'Claves privadas'),
			(r'authorization', 'Tokens de autorización'),
			(r'cookie', 'Cookies'),
			(r'session[_-]?id', 'Session IDs')
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta logging de información sensible"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de logging
		for func_name in self.logging_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si contiene información sensible
				for pattern, sensitive_type in self.sensitive_patterns:
					if re.search(pattern, line, re.IGNORECASE):
						# Verificar si está siendo logueado
						if func_name.lower() in line.lower():
							# Verificar si hay sanitización
							has_sanitization = False
							start_line = max(0, line_num - 5)
							end_line = min(len(lines), line_num + 5)
							context = '\n'.join(lines[start_line:end_line])
							
							sanitization_patterns = [
								r'mask', r'redact', r'hide', r'remove',
								r'\*{4,}', r'\[REDACTED\]', r'\[HIDDEN\]',
								r'substring', r'[:4]', r'[-4:]'  # Solo mostrar parte
							]
							
							has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
							
							if not has_sanitization:
								findings.append(self.create_finding(
									title=f"🚨 Sensitive Data Exposure - Logging de {sensitive_type}",
									description=(
										f"⚠️ VULNERABILIDAD ALTA: Se detectó logging de {sensitive_type} sin sanitización.\n\n"
										f"📋 DETALLES:\n"
										f"• Ubicación: Línea {line_num}\n"
										f"• Tipo: {sensitive_type}\n"
										f"• Riesgo: ALTO - Exposición de información sensible\n\n"
										f"🔍 IMPACTO:\n"
										f"• La información sensible queda en logs del servidor\n"
										f"• Los logs pueden ser accesibles a personal no autorizado\n"
										f"• Los logs pueden ser filtrados en incidentes de seguridad\n"
										f"• Violación de regulaciones (GDPR, PCI-DSS)\n"
										f"• Compromiso de credenciales y datos personales\n\n"
										f"💥 EJEMPLO:\n"
										f"Si se loguea un request completo:\n"
										f"  logger.info(f'Login attempt: {username}, {password}')\n"
										f"Las contraseñas quedan en logs en texto plano\n\n"
										f"💡 SOLUCIÓN:\n"
										f"1. NUNCA loguees contraseñas, tokens o datos sensibles\n"
										f"2. Sanitiza datos antes de loguearlos\n"
										f"3. Usa máscaras para datos sensibles (****)\n"
										f"4. Implementa redacción automática en logs\n"
										f"5. Revisa y limpia logs antiguos regularmente\n"
										f"6. Restringe acceso a logs\n"
										f"7. Encripta logs que contengan datos sensibles"
									),
									severity=Severity.HIGH,
									line=line_num,
									col=call.get('col', 0),
									code_snippet=line.strip(),
									recommendation=(
										"🔒 REMEDIACIÓN:\n"
										"❌ MAL: logger.info(f'Password: {password}')\n"
										"✅ BIEN: logger.info('Password: [REDACTED]')\n\n"
										"❌ MAL: logger.debug(f'Token: {token}')\n"
										"✅ BIEN: logger.debug(f'Token: {token[:4]}...{token[-4:]}')\n\n"
										"O mejor aún, no loguees información sensible en absoluto."
									)
								))
								break
		
		return findings

