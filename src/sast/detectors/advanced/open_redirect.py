"""
Detector de Open Redirect
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class OpenRedirectDetector(BaseDetector):
	"""Detecta vulnerabilidades de Open Redirect"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de redirección
		self.redirect_functions = [
			'redirect', 'sendRedirect', 'Location',
			'response.redirect', 'HttpResponseRedirect',
			'redirect_to', 'redirect_back', 'return redirect'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de Open Redirect"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de redirección que usan input del usuario
		for func_name in self.redirect_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si usa input del usuario
				user_input_patterns = [
					r'request\.', r'input\(', r'argv', r'\$_GET', r'\$_POST',
					r'req\.', r'params\.', r'query\.', r'body\.', r'form\.',
					r'return_url', r'redirect_url', r'next', r'url'
				]
				
				has_user_input = any(re.search(pattern, line, re.IGNORECASE) for pattern in user_input_patterns)
				
				if has_user_input:
					# Verificar si hay validación de URL
					has_validation = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					validation_patterns = [
						r'is_safe_url', r'validate.*url', r'whitelist',
						r'allowed.*domain', r'check.*origin', r'verify.*url'
					]
					
					has_validation = any(re.search(pattern, context, re.IGNORECASE) for pattern in validation_patterns)
					
					# Verificar si contiene URLs externas
					has_external_url = re.search(r'https?://[^/]+', line, re.IGNORECASE)
					
					if not has_validation and has_external_url:
						findings.append(self.create_finding(
							title="🚨 Open Redirect - Redirección sin Validación",
							description=(
								f"⚠️ VULNERABILIDAD MEDIA: Se detectó redirección con input del usuario sin validación.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: MEDIO - Permite phishing y ataques\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden redirigir a usuarios a sitios maliciosos\n"
								f"• Facilita ataques de phishing\n"
								f"• Puede ser usado para robar credenciales\n"
								f"• Bypass de controles de seguridad\n"
								f"• Daña la confianza del usuario\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una aplicación redirige después de login:\n"
								f"  redirect(request.GET.get('next'))\n"
								f"Un atacante podría crear:\n"
								f"  /login?next=https://evil.com/phishing\n"
								f"Para redirigir usuarios a un sitio malicioso\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Valida que las URLs de redirección sean relativas o del mismo dominio\n"
								f"2. Usa whitelist de URLs permitidas\n"
								f"3. Verifica el dominio antes de redirigir\n"
								f"4. Usa URLs relativas cuando sea posible\n"
								f"5. Implementa función is_safe_url()"
							),
							severity=Severity.MEDIUM,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: redirect(request.GET.get('next'))\n"
								"✅ BIEN:\n"
								"  next_url = request.GET.get('next')\n"
								"  if is_safe_url(next_url, allowed_hosts):\n"
								"      redirect(next_url)\n"
								"  else:\n"
								"      redirect('/')\n\n"
								"O usa solo URLs relativas."
							)
						))
		
		return findings


