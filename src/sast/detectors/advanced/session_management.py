"""
Detector de gestión insegura de sesiones
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class SessionManagementDetector(BaseDetector):
	"""Detecta problemas en la gestión de sesiones"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de sesión
		self.session_functions = [
			'session_start', 'session_create', 'session_id',
			'getSession', 'createSession', 'HttpSession',
			'request.session', 'flask.session', 'django.session'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta problemas en gestión de sesiones"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar problemas comunes de sesión
		for line_num, line in enumerate(lines, 1):
			# 1. Session fixation - regenerar ID después de login
			if 'login' in line.lower() or 'authenticate' in line.lower():
				# Verificar si regenera session ID
				start_line = max(0, line_num - 5)
				end_line = min(len(lines), line_num + 10)
				context = '\n'.join(lines[start_line:end_line])
				
				regenerate_patterns = [
					'session_regenerate_id', 'regenerate_session_id',
					'session.invalidate', 'session.destroy',
					'request.session.cycle_key'
				]
				
				has_regeneration = any(re.search(pattern, context, re.IGNORECASE) for pattern in regenerate_patterns)
				
				if not has_regeneration:
					findings.append(self.create_finding(
						title="🚨 Session Fixation - No Regeneración de Session ID",
						description=(
							f"⚠️ VULNERABILIDAD MEDIA: No se regenera el session ID después de login.\n\n"
							f"📋 DETALLES:\n"
							f"• Ubicación: Línea {line_num}\n"
							f"• Problema: Session fixation\n"
							f"• Riesgo: MEDIO - Permite hijacking de sesión\n\n"
							f"🔍 IMPACTO:\n"
							f"• Un atacante puede fijar un session ID antes del login\n"
							f"• Después del login, el usuario usa el ID del atacante\n"
							f"• El atacante puede acceder a la sesión autenticada\n"
							f"• Compromiso de cuenta del usuario\n\n"
							f"💡 SOLUCIÓN:\n"
							f"1. Siempre regenera el session ID después de login exitoso\n"
							f"2. Invalida la sesión anterior\n"
							f"3. Genera un nuevo ID de sesión seguro\n"
							f"4. Implementa timeout de sesión"
						),
						severity=Severity.MEDIUM,
						line=line_num,
						col=0,
						code_snippet=line.strip(),
						recommendation="Regenera el session ID después de cada login exitoso para prevenir session fixation."
					))
			
			# 2. Session timeout muy largo o sin timeout
			if any(func in line.lower() for func in self.session_functions):
				if 'timeout' in line.lower() or 'expire' in line.lower():
					# Buscar valores de timeout
					timeout_match = re.search(r'timeout\s*[=:]\s*(\d+)', line, re.IGNORECASE)
					if timeout_match:
						timeout_value = int(timeout_match.group(1))
						# Timeout muy largo (más de 24 horas en segundos)
						if timeout_value > 86400:
							findings.append(self.create_finding(
								title="🚨 Session Timeout Muy Largo",
								description=f"El timeout de sesión es muy largo ({timeout_value} segundos), lo que aumenta el riesgo de hijacking.",
								severity=Severity.MEDIUM,
								line=line_num,
								col=0,
								code_snippet=line.strip(),
								recommendation="Implementa timeout de sesión razonable (15-30 minutos de inactividad)."
							))
			
			# 3. Session en URL (peligroso)
			if 'session_id' in line.lower() and ('url' in line.lower() or 'query' in line.lower() or 'get' in line.lower()):
				findings.append(self.create_finding(
					title="🚨 Session ID en URL - Exposición de Sesión",
					description=(
						f"⚠️ VULNERABILIDAD ALTA: El session ID se está pasando en la URL.\n\n"
						f"📋 DETALLES:\n"
						f"• Ubicación: Línea {line_num}\n"
						f"• Problema: Session ID en URL\n"
						f"• Riesgo: ALTO - Exposición en logs, referrers, historial\n\n"
						f"🔍 IMPACTO:\n"
						f"• El session ID aparece en logs del servidor\n"
						f"• Se puede filtrar a través de referrers\n"
						f"• Queda en historial del navegador\n"
						f"• Puede ser compartido accidentalmente\n"
						f"• Facilita session hijacking\n\n"
						f"💡 SOLUCIÓN:\n"
						f"1. NUNCA pongas session IDs en URLs\n"
						f"2. Usa cookies HTTP-only y Secure\n"
						f"3. Usa cookies con flag SameSite\n"
						f"4. Implementa regeneración periódica de session ID"
					),
					severity=Severity.HIGH,
					line=line_num,
					col=0,
					code_snippet=line.strip(),
					recommendation="Usa cookies HTTP-only en lugar de pasar session IDs en URLs."
				))
		
		return findings


