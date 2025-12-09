"""
Detector de Template Injection (SSTI - Server-Side Template Injection)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class TemplateInjectionDetector(BaseDetector):
	"""Detecta vulnerabilidades de Template Injection"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de templates
		self.template_functions = [
			'render', 'render_template', 'template', 'render_to_string',
			'jinja2.Template', 'django.template', 'mako.template',
			'erb', 'ejs', 'handlebars', 'mustache', 'twig',
			'Template.render', 'Template.process'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de Template Injection"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de template que usan input del usuario
		for func_name in self.template_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si usa input del usuario directamente en template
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
						r'escape', r'sanitize', r'autoescape.*True',
						r'Markup', r'escape_html', r'html_escape'
					]
					
					has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
					
					# Verificar si autoescape está deshabilitado
					autoescape_disabled = re.search(r'autoescape.*False', context, re.IGNORECASE)
					
					if not has_sanitization or autoescape_disabled:
						findings.append(self.create_finding(
							title="🚨 Template Injection (SSTI) - Renderizado de Template con Input del Usuario",
							description=(
								f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó renderizado de template con input del usuario sin sanitización.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: CRÍTICO - Permite ejecución de código\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden inyectar código en templates\n"
								f"• Ejecución de código del lado del servidor\n"
								f"• Acceso completo al servidor\n"
								f"• Lectura de archivos, ejecución de comandos\n"
								f"• Compromiso total del sistema\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si un template usa input del usuario:\n"
								f"  template = f\"Hello {username}\"\n"
								f"  render(template)\n"
								f"Un atacante podría enviar: {{7*7}} o ${{7*7}}\n"
								f"Para ejecutar código en el template\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. NUNCA uses input del usuario directamente en templates\n"
								f"2. Pasa datos como variables al template\n"
								f"3. Habilita autoescape en el motor de templates\n"
								f"4. Sanitiza todo el input antes de renderizar\n"
								f"5. Usa whitelist de caracteres permitidos\n"
								f"6. Considera usar templates pre-compilados"
							),
							severity=Severity.CRITICAL,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: render_template(f\"Hello {username}\")\n"
								"✅ BIEN:\n"
								"  render_template('template.html', username=escape(username))\n\n"
								"O mejor aún, pasa datos como contexto separado del template."
							)
						))
		
		return findings


