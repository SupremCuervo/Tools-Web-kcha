"""
Detector de vulnerabilidades complejas mediante análisis avanzado
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class ComplexVulnsDetector(BaseDetector):
	"""Detecta vulnerabilidades complejas que requieren análisis profundo"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta vulnerabilidades complejas
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# 1. Deserialización insegura
		deserialization_patterns = [
			'pickle.loads', 'pickle.load',
			'yaml.load', 'yaml.load_all',
			'json.loads',  # Puede ser peligroso si se usa con input no confiable
			'unserialize', 'unpickle'
		]
		
		# 2. Path traversal
		file_operations = [
			'open(', 'file(', 'readfile', 'fopen',
			'FileInputStream', 'FileReader'
		]
		
		# 3. Command injection
		command_patterns = [
			'os.system', 'subprocess.call', 'subprocess.Popen',
			'exec(', 'shell_exec', 'passthru', 'popen'
		]
		
		# 4. XXE (XML External Entity)
		xml_patterns = [
			'xml.etree', 'lxml', 'xml.dom', 'xml.sax',
			'SimpleXMLElement', 'DOMDocument'
		]
		
		# Buscar deserialización insegura
		for line_num, line in enumerate(lines, 1):
			for pattern in deserialization_patterns:
				if pattern in line:
					# Verificar si hay validación del input
					context = ' '.join(lines[max(0, line_num-5):line_num+2])
					validation_patterns = ['validate', 'whitelist', 'sanitize', 'check']
					has_validation = any(pat in context.lower() for pat in validation_patterns)
					
					if not has_validation:
						findings.append(self.create_finding(
							title="Insecure Deserialization",
							description=f"Se detectó deserialización ({pattern}) sin validación adecuada del input, lo cual puede permitir ejecución de código remoto.",
							severity=Severity.CRITICAL,
							line=line_num,
							col=0,
							code_snippet=line.strip(),
							recommendation="Nunca deserialices datos de fuentes no confiables. Si es necesario, usa formatos seguros como JSON y valida estrictamente el input."
						))
			
			# Buscar path traversal
			for file_op in file_operations:
				if file_op in line:
					# Buscar si hay variables de usuario en la ruta
					user_input_patterns = ['request', '$_GET', '$_POST', 'argv', 'input']
					uses_user_input = any(pat in line for pat in user_input_patterns)
					
					if uses_user_input:
						# Verificar si hay sanitización de path
						path_sanitization = ['os.path.join', 'path.normalize', 'realpath', 'basename']
						has_sanitization = any(pat in line for pat in path_sanitization)
						
						if not has_sanitization:
							findings.append(self.create_finding(
								title="Potential Path Traversal",
								description=f"Operación de archivo ({file_op}) usa input del usuario sin sanitización adecuada, lo cual puede permitir path traversal.",
								severity=Severity.HIGH,
								line=line_num,
								col=0,
								code_snippet=line.strip(),
								recommendation="Sanitiza y valida todas las rutas de archivo. Usa funciones como os.path.join() y os.path.basename() para prevenir path traversal."
							))
			
			# Buscar command injection
			for cmd_pattern in command_patterns:
				if cmd_pattern in line:
					# Verificar si hay variables de usuario
					user_input_patterns = ['request', '$_GET', '$_POST', 'argv', 'input', '+']
					uses_user_input = any(pat in line for pat in user_input_patterns)
					
					if uses_user_input:
						# Verificar si hay sanitización
						sanitization_patterns = ['shlex.quote', 'escapeshellarg', 'escapeshellcmd']
						has_sanitization = any(pat in line for pat in sanitization_patterns)
						
						if not has_sanitization:
							findings.append(self.create_finding(
								title="Potential Command Injection",
								description=f"Ejecución de comando ({cmd_pattern}) con input del usuario sin sanitización adecuada.",
								severity=Severity.CRITICAL,
								line=line_num,
								col=0,
								code_snippet=line.strip(),
								recommendation="Nunca ejecutes comandos del sistema con input del usuario. Si es necesario, usa funciones seguras como subprocess con argumentos separados y valida estrictamente el input."
							))
			
			# Buscar XXE
			for xml_pattern in xml_patterns:
				if xml_pattern in line:
					# Buscar configuración de entidades externas
					context = ' '.join(lines[max(0, line_num-10):line_num+5])
					disable_entities_patterns = ['resolve_entities=False', 'setFeature', 'XMLConstants.FEATURE_SECURE_PROCESSING']
					has_protection = any(pat in context for pat in disable_entities_patterns)
					
					if not has_protection:
						findings.append(self.create_finding(
							title="Potential XXE Vulnerability",
							description=f"Procesamiento XML ({xml_pattern}) sin deshabilitar entidades externas, lo cual puede permitir XXE attacks.",
							severity=Severity.HIGH,
							line=line_num,
							col=0,
							code_snippet=line.strip(),
							recommendation="Deshabilita el procesamiento de entidades externas en parsers XML para prevenir ataques XXE."
						))
		
		return findings

