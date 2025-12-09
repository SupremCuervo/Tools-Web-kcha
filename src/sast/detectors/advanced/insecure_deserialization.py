"""
Detector de Deserialización Insegura (mejorado)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class InsecureDeserializationDetector(BaseDetector):
	"""Detecta deserialización insegura de forma más profunda"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de deserialización
		self.deserialize_functions = [
			'pickle.loads', 'pickle.load', 'pickle.Unpickler',
			'yaml.load', 'yaml.load_all', 'yaml.safe_load',
			'json.loads', 'json.load',
			'marshal.loads', 'marshal.load',
			'PHPUnserialize', 'unserialize',
			'ObjectInputStream', 'readObject',
			'BinaryFormatter.Deserialize', 'SoapFormatter.Deserialize',
			'JavaScriptSerializer.Deserialize'
		]
		
		# Funciones seguras
		self.safe_functions = [
			'yaml.safe_load', 'json.loads',  # JSON es relativamente seguro
			'ObjectMapper.readValue'  # Jackson con configuración segura
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta deserialización insegura"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de deserialización
		for func_name in self.deserialize_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si es una función segura
				is_safe = any(safe_func in func_name for safe_func in self.safe_functions)
				if is_safe:
					continue
				
				# Verificar si usa input del usuario
				user_input_patterns = [
					r'request\.', r'input\(', r'argv', r'\$_GET', r'\$_POST',
					r'req\.', r'params\.', r'query\.', r'body\.', r'form\.',
					r'file_get_contents', r'readfile', r'fread'
				]
				
				has_user_input = any(re.search(pattern, line, re.IGNORECASE) for pattern in user_input_patterns)
				
				if has_user_input:
					# Verificar si hay validación
					has_validation = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					validation_patterns = [
						r'validate', r'whitelist', r'sanitize', r'check',
						r'safe_load', r'allowlist'
					]
					
					has_validation = any(re.search(pattern, context, re.IGNORECASE) for pattern in validation_patterns)
					
					if not has_validation:
						# Determinar severidad según el tipo
						severity = Severity.CRITICAL
						if 'json' in func_name.lower():
							severity = Severity.MEDIUM  # JSON es menos peligroso
						
						findings.append(self.create_finding(
							title="🚨 Insecure Deserialization - Deserialización de Datos No Confiables",
							description=(
								f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó deserialización de datos no confiables usando {func_name}.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: CRÍTICO - Permite ejecución de código remoto\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden deserializar objetos maliciosos\n"
								f"• Ejecución de código arbitrario en el servidor\n"
								f"• Acceso completo al sistema\n"
								f"• RCE (Remote Code Execution)\n"
								f"• Compromiso total del servidor\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Con pickle en Python:\n"
								f"  import pickle\n"
								f"  import os\n"
								f"  class RCE:\n"
								f"      def __reduce__(self):\n"
								f"          return (os.system, ('rm -rf /',))\n"
								f"  malicious = pickle.dumps(RCE())\n"
								f"  pickle.loads(malicious)  # Ejecuta el comando\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. NUNCA deserialices datos de fuentes no confiables\n"
								f"2. Usa formatos seguros (JSON con validación)\n"
								f"3. Para YAML, usa yaml.safe_load en lugar de yaml.load\n"
								f"4. Para pickle, considera alternativas más seguras\n"
								f"5. Valida y sanitiza datos antes de deserializar\n"
								f"6. Implementa whitelist de clases permitidas\n"
								f"7. Usa deserialización con restricciones"
							),
							severity=severity,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: pickle.loads(user_data)\n"
								"❌ MAL: yaml.load(user_data)\n"
								"✅ BIEN: yaml.safe_load(user_data)\n"
								"✅ BIEN: json.loads(user_data)  # JSON es más seguro\n\n"
								"O mejor aún, usa formatos de datos estructurados seguros."
							)
						))
		
		return findings

