"""
Detector de Path Traversal (Directory Traversal)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class PathTraversalDetector(BaseDetector):
	"""Detecta vulnerabilidades de Path Traversal"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# Funciones de operaciones de archivos
		self.file_functions = [
			'open', 'file', 'readfile', 'fopen', 'file_get_contents',
			'FileInputStream', 'FileReader', 'FileWriter', 'FileOutputStream',
			'readFile', 'readFileSync', 'writeFile', 'fs.readFile',
			'File.Open', 'File.ReadAllText', 'StreamReader'
		]
		
		# Patrones de path traversal
		self.traversal_patterns = [
			r'\.\./', r'\.\.\\', r'\.\./\.\./', r'\.\.\\\.\.\\',
			r'%2e%2e%2f', r'%2e%2e%5c', r'\.\.%2f', r'\.\.%5c'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de Path Traversal"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de archivos que usan input del usuario
		for func_name in self.file_functions:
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
					# Verificar si contiene patrones de traversal
					has_traversal = any(re.search(pattern, line, re.IGNORECASE) for pattern in self.traversal_patterns)
					
					# Verificar si hay sanitización
					has_sanitization = False
					start_line = max(0, line_num - 5)
					end_line = min(len(lines), line_num + 5)
					context = '\n'.join(lines[start_line:end_line])
					
					sanitization_patterns = [
						r'os\.path\.', r'path\.join', r'basename', r'normpath',
						r'realpath', r'canonical', r'sanitize', r'validate.*path'
					]
					
					has_sanitization = any(re.search(pattern, context, re.IGNORECASE) for pattern in sanitization_patterns)
					
					if not has_sanitization or has_traversal:
						findings.append(self.create_finding(
							title="🚨 Path Traversal (Directory Traversal) - Acceso Inseguro a Archivos",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {func_name} con input del usuario sin sanitización adecuada.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: ALTO - Permite acceso a archivos fuera del directorio permitido\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden acceder a archivos fuera del directorio web\n"
								f"• Lectura de archivos sensibles (/etc/passwd, config files)\n"
								f"• Acceso a código fuente de la aplicación\n"
								f"• Exposición de información sensible\n"
								f"• Posible escalada a RCE en algunos casos\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una aplicación lee archivos basados en input:\n"
								f"  filename = request.GET.get('file')\n"
								f"  content = open(filename).read()\n"
								f"Un atacante podría enviar: ../../../etc/passwd\n"
								f"Para leer archivos del sistema\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Usa funciones de path seguras (os.path.join, pathlib)\n"
								f"2. Normaliza y valida rutas antes de usarlas\n"
								f"3. Usa whitelist de archivos permitidos\n"
								f"4. Sanitiza input eliminando .. y caracteres especiales\n"
								f"5. Usa rutas absolutas con base directory fijo\n"
								f"6. Implementa chroot jail si es posible"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: open(user_filename)\n"
								"✅ BIEN (Python):\n"
								"  import os\n"
								"  base_dir = '/safe/directory'\n"
								"  filename = os.path.basename(user_filename)\n"
								"  safe_path = os.path.join(base_dir, filename)\n"
								"  if not safe_path.startswith(base_dir):\n"
								"      raise ValueError('Path inválido')\n"
								"  open(safe_path)\n\n"
								"O usa pathlib.Path para manejo seguro de rutas."
							)
						))
		
		return findings


