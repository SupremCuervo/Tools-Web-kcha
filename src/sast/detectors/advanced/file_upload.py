"""
Detector de File Upload Inseguro
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class FileUploadDetector(BaseDetector):
	"""Detecta problemas en la subida de archivos"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones de subida de archivos
		self.upload_functions = [
			'upload', 'save_uploaded_file', 'move_uploaded_file',
			'FileField', 'ImageField', 'MultipartFile',
			'request.FILES', 'req.files', 'req.file',
			'$_FILES', 'file_get_contents', 'fwrite',
			'FileInputStream', 'FileOutputStream'
		]
		
		# Extensiones peligrosas
		self.dangerous_extensions = [
			'.php', '.jsp', '.asp', '.aspx', '.exe', '.sh', '.bat',
			'.cmd', '.com', '.pif', '.scr', '.vbs', '.js', '.jar',
			'.war', '.ear', '.py', '.rb', '.pl', '.cgi'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta problemas en subida de archivos"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de subida
		for func_name in self.upload_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si hay validación
				has_validation = False
				start_line = max(0, line_num - 15)
				end_line = min(len(lines), line_num + 15)
				context = '\n'.join(lines[start_line:end_line])
				
				# Patrones de validación
				validation_patterns = [
					r'\.endswith\(', r'\.extension', r'content_type',
					r'whitelist', r'allowlist', r'validate.*file',
					r'check.*extension', r'allowed.*ext', r'file.*type',
					r'image/jpeg', r'image/png', r'application/pdf'
				]
				
				has_validation = any(re.search(pattern, context, re.IGNORECASE) for pattern in validation_patterns)
				
				# Verificar si valida contenido (no solo extensión)
				has_content_validation = re.search(r'content.*type|mime.*type|magic.*number', context, re.IGNORECASE)
				
				# Verificar si valida tamaño
				has_size_validation = re.search(r'size|length|max.*size|file.*size', context, re.IGNORECASE)
				
				# Verificar si renombra archivos
				has_rename = re.search(r'rename|uuid|random|hash|timestamp', context, re.IGNORECASE)
				
				if not has_validation:
					findings.append(self.create_finding(
						title="🚨 Insecure File Upload - Sin Validación de Archivos",
						description=(
							f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó subida de archivos sin validación adecuada.\n\n"
							f"📋 DETALLES:\n"
							f"• Ubicación: Línea {line_num}\n"
							f"• Función: {func_name}\n"
							f"• Riesgo: CRÍTICO - Permite subida de archivos maliciosos\n\n"
							f"🔍 IMPACTO:\n"
							f"• Los atacantes pueden subir archivos ejecutables\n"
							f"• Ejecución de código remoto (webshells)\n"
							f"• Defacement del sitio web\n"
							f"• Acceso completo al servidor\n"
							f"• Compromiso total del sistema\n\n"
							f"💥 EJEMPLO DE ATAQUE:\n"
							f"Un atacante puede subir un archivo PHP malicioso:\n"
							f"  <?php system($_GET['cmd']); ?>\n"
							f"Y luego ejecutarlo visitando: /uploads/malicious.php?cmd=whoami\n\n"
							f"💡 SOLUCIÓN:\n"
							f"1. Implementa whitelist de extensiones permitidas\n"
							f"2. Valida el tipo MIME real del archivo (no confíes en la extensión)\n"
							f"3. Valida el contenido del archivo (magic numbers)\n"
							f"4. Renombra archivos con nombres seguros (UUID, hash)\n"
							f"5. Almacena archivos fuera del directorio web\n"
							f"6. Limita el tamaño máximo de archivos\n"
							f"7. Escanea archivos con antivirus\n"
							f"8. Deshabilita ejecución en directorio de uploads"
						),
						severity=Severity.CRITICAL,
						line=line_num,
						col=call.get('col', 0),
						code_snippet=line.strip(),
						recommendation=(
							"🔒 REMEDIACIÓN:\n"
							"1. Whitelist de extensiones: ['jpg', 'png', 'pdf']\n"
							"2. Validar MIME type real del archivo\n"
							"3. Renombrar: filename = uuid.uuid4().hex + '.jpg'\n"
							"4. Almacenar fuera de web root\n"
							"5. Validar tamaño: if file.size > MAX_SIZE: reject\n"
							"6. Escanear con antivirus antes de guardar"
						)
					))
				elif not has_content_validation:
					findings.append(self.create_finding(
						title="🚨 File Upload - Validación Solo por Extensión",
						description="La validación de archivos solo verifica la extensión, no el contenido real. Los atacantes pueden cambiar la extensión de archivos maliciosos.",
						severity=Severity.HIGH,
						line=line_num,
						col=call.get('col', 0),
						code_snippet=line.strip(),
						recommendation="Valida el tipo MIME real y el contenido del archivo, no solo la extensión."
					))
				elif not has_size_validation:
					findings.append(self.create_finding(
						title="🚨 File Upload - Sin Validación de Tamaño",
						description="No se valida el tamaño máximo de archivos, lo que puede permitir ataques de DoS.",
						severity=Severity.MEDIUM,
						line=line_num,
						col=call.get('col', 0),
						code_snippet=line.strip(),
						recommendation="Implementa límite de tamaño máximo para archivos subidos."
					))
				elif not has_rename:
					findings.append(self.create_finding(
						title="🚨 File Upload - Sin Renombrado de Archivos",
						description="Los archivos se guardan con su nombre original, lo que puede permitir sobrescritura y otros ataques.",
						severity=Severity.MEDIUM,
						line=line_num,
						col=call.get('col', 0),
						code_snippet=line.strip(),
						recommendation="Renombra archivos con nombres únicos y seguros (UUID, hash) antes de guardarlos."
					))
		
		return findings

