"""
Detector de Command Injection
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class CommandInjectionDetector(BaseDetector):
	"""Detecta vulnerabilidades de Command Injection"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# Funciones que ejecutan comandos del sistema
		self.command_functions = [
			'os.system', 'os.popen', 'os.exec', 'os.spawn',
			'subprocess.call', 'subprocess.Popen', 'subprocess.run',
			'subprocess.check_call', 'subprocess.check_output',
			'exec', 'eval', 'shell_exec', 'system', 'passthru',
			'popen', 'proc_open', 'exec', 'Runtime.exec',
			'Process.Start', 'ProcessBuilder'
		]
		
		# Caracteres peligrosos para command injection
		self.dangerous_chars = [
			';', '|', '&', '`', '$', '(', ')', '<', '>',
			'\n', '\r', '&&', '||', '$(', '${'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de Command Injection"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de ejecución de comandos
		for func_name in self.command_functions:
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
						r'shlex\.quote', r'escapeshellarg', r'escapeshellcmd',
						r'sanitize', r'validate', r'whitelist', r'allowlist',
						r'subprocess.*shell=False'  # shell=False es más seguro
					]
					
					has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
					
					# Verificar si contiene caracteres peligrosos
					has_dangerous_chars = any(char in line for char in self.dangerous_chars)
					
					# Verificar si usa shell=True (peligroso)
					uses_shell = 'shell=True' in context or 'shell=1' in context
					
					if not has_sanitization or (has_dangerous_chars and uses_shell):
						findings.append(self.create_finding(
							title="🚨 Command Injection - Ejecución de Comandos con Input del Usuario",
							description=(
								f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó uso de {func_name} con input del usuario sin sanitización adecuada.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: CRÍTICO - Permite ejecución de comandos arbitrarios\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden ejecutar comandos del sistema operativo\n"
								f"• Acceso completo al servidor\n"
								f"• Robo de datos, modificación de archivos\n"
								f"• Instalación de backdoors\n"
								f"• Compromiso total del sistema\n"
								f"• Posible pivoting a otros sistemas\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una aplicación ejecuta comandos con input del usuario:\n"
								f"  cmd = request.GET.get('cmd')\n"
								f"  os.system(f'ping {cmd}')\n"
								f"Un atacante podría enviar: 8.8.8.8; rm -rf /\n"
								f"Para ejecutar comandos adicionales\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. NUNCA uses input del usuario directamente en comandos\n"
								f"2. Usa subprocess con lista de argumentos (shell=False)\n"
								f"3. Sanitiza input usando shlex.quote o equivalente\n"
								f"4. Usa whitelist de comandos permitidos\n"
								f"5. Valida y restringe caracteres permitidos\n"
								f"6. Considera usar APIs en lugar de comandos del sistema\n"
								f"7. Ejecuta con permisos mínimos necesarios"
							),
							severity=Severity.CRITICAL,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: os.system(f'ping {user_input}')\n"
								"❌ MAL: subprocess.call(f'ping {user_input}', shell=True)\n"
								"✅ BIEN (Python):\n"
								"  import subprocess\n"
								"  import shlex\n"
								"  # Validar input primero\n"
								"  if not re.match(r'^[0-9.]+$', user_input):\n"
								"      raise ValueError('Input inválido')\n"
								"  # Usar lista de argumentos, no shell\n"
								"  subprocess.call(['ping', '-c', '4', user_input])\n\n"
								"O mejor aún, usa una librería específica en lugar de comandos del sistema."
							)
						))
		
		return findings


