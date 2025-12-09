"""
Detector de CSRF (Cross-Site Request Forgery)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class CSRFDetector(BaseDetector):
	"""Detecta falta de protección CSRF"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# Frameworks y funciones que deberían tener CSRF protection
		self.framework_patterns = {
			'flask': ['@app.route', 'Flask(', 'flask.Flask'],
			'django': ['@csrf_exempt', 'csrf_exempt', 'django.views'],
			'express': ['app.post', 'app.put', 'app.delete', 'express()'],
			'rails': ['post', 'put', 'delete', 'patch'],
			'spring': ['@PostMapping', '@PutMapping', '@DeleteMapping']
		}
		
		# Métodos HTTP que requieren protección CSRF
		self.state_changing_methods = ['POST', 'PUT', 'DELETE', 'PATCH']
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta falta de protección CSRF"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Detectar framework
		detected_framework = None
		for framework, patterns in self.framework_patterns.items():
			if any(pattern in source for pattern in patterns):
				detected_framework = framework
				break
		
		if not detected_framework:
			return findings
		
		# Buscar endpoints que modifican estado sin protección CSRF
		for line_num, line in enumerate(lines, 1):
			# Buscar métodos HTTP peligrosos
			for method in self.state_changing_methods:
				if method.lower() in line.lower():
					# Verificar si hay protección CSRF
					has_csrf_protection = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					# Patrones de protección según framework
					csrf_patterns = {
						'flask': [r'@csrf\.protect', r'csrf\.validate', r'csrf_token'],
						'django': [r'@csrf_protect', r'csrf_protect', r'csrfmiddlewaretoken'],
						'express': [r'csurf', r'csrf', r'csrfProtection'],
						'rails': [r'protect_from_forgery', r'csrf_token'],
						'spring': [r'@CsrfToken', r'CsrfToken', r'csrf\(\)']
					}
					
					patterns = csrf_patterns.get(detected_framework, [])
					has_csrf_protection = any(re.search(pattern, context, re.IGNORECASE) for pattern in patterns)
					
					# Verificar si está explícitamente exento
					is_exempt = False
					exempt_patterns = {
						'django': [r'@csrf_exempt', r'csrf_exempt'],
						'flask': [r'@csrf.exempt', r'csrf\.exempt']
					}
					
					exempt_pats = exempt_patterns.get(detected_framework, [])
					is_exempt = any(re.search(pattern, context, re.IGNORECASE) for pattern in exempt_pats)
					
					if not has_csrf_protection and not is_exempt:
						findings.append(self.create_finding(
							title="🚨 CSRF (Cross-Site Request Forgery) - Falta de Protección",
							description=(
								f"⚠️ VULNERABILIDAD MEDIA: Se detectó endpoint {method} sin protección CSRF en {detected_framework}.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Framework: {detected_framework}\n"
								f"• Método: {method}\n"
								f"• Riesgo: MEDIO - Permite acciones no autorizadas\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden hacer que usuarios autenticados ejecuten acciones sin su conocimiento\n"
								f"• Cambio de contraseñas, transferencias, modificaciones de datos\n"
								f"• Escalada de privilegios en algunos casos\n"
								f"• Violación de integridad de datos\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Un atacante crea una página maliciosa que hace:\n"
								f"  <form action=\"https://victim.com/transfer\" method=\"POST\">\n"
								"    <input name=\"amount\" value=\"1000\">\n"
								"    <input name=\"to\" value=\"attacker\">\n"
								"  </form>\n"
								"  <script>document.forms[0].submit()</script>\n"
								"Si el usuario está autenticado, la transferencia se ejecuta\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Habilita protección CSRF del framework\n"
								f"2. Usa tokens CSRF en todos los formularios\n"
								f"3. Valida tokens en el servidor\n"
								f"4. Usa SameSite cookies cuando sea posible\n"
								f"5. Verifica el header Origin/Referer\n"
								f"6. Implementa double-submit cookies"
							),
							severity=Severity.MEDIUM,
							line=line_num,
							col=0,
							code_snippet=line.strip(),
							recommendation=(
								f"🔒 REMEDIACIÓN:\n"
								f"Para {detected_framework}:\n"
								f"• Django: Asegúrate de que 'django.middleware.csrf.CsrfViewMiddleware' esté en MIDDLEWARE\n"
								f"• Flask: Usa Flask-WTF con @csrf.protect\n"
								f"• Express: Instala y usa csurf middleware\n"
								f"• Rails: protect_from_forgery está habilitado por defecto\n"
								f"• Spring: Habilita CSRF protection en configuración de seguridad"
							)
						))
						break
		
		return findings


