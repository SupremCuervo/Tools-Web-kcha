"""
Detector de secretos hardcodeados (contraseñas, API keys, tokens)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class HardcodedSecretsDetector(BaseDetector):
	"""Detecta secretos hardcodeados en el código"""
	
	def __init__(self, level: str = "basic"):
		super().__init__(level)
		# Patrones comunes de secretos
		self.secret_patterns = [
			(r'password\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded password'),
			(r'api[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded API key'),
			(r'secret[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded secret key'),
			(r'token\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded token'),
			(r'aws[_-]?access[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded AWS access key'),
			(r'aws[_-]?secret[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded AWS secret key'),
			(r'private[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', 'Hardcoded private key'),
		]
		
		# Patrones de valores que parecen secretos
		self.value_patterns = [
			(r'["\'](sk_live_[a-zA-Z0-9]{24,})["\']', 'Stripe secret key'),
			(r'["\'](AIza[0-9A-Za-z-_]{35})["\']', 'Google API key'),
			(r'["\'](AKIA[0-9A-Z]{16})["\']', 'AWS access key ID'),
			(r'["\']([0-9a-f]{32})["\']', 'Possible MD5 hash or secret'),
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta secretos hardcodeados
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar patrones de variables con secretos
		for pattern, title in self.secret_patterns:
			for line_num, line in enumerate(lines, 1):
				match = re.search(pattern, line, re.IGNORECASE)
				if match:
					findings.append(self.create_finding(
						title=title,
						description=(
							f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó un {title.lower()} directamente hardcodeado en el código fuente.\n\n"
							f"📋 DETALLES:\n"
							f"• Ubicación: Línea {line_num}, Columna {match.start()}\n"
							f"• Tipo: Credencial sensible expuesta en código\n"
							f"• Riesgo: CRÍTICO - Exposición de secretos en repositorio\n\n"
							f"🔍 IMPACTO:\n"
							f"• Si este código se sube a un repositorio público (GitHub, GitLab, etc.), los atacantes pueden robar estas credenciales\n"
							f"• Permite acceso no autorizado a servicios, APIs o bases de datos\n"
							f"• Puede resultar en pérdida de datos, violación de privacidad y costos financieros\n"
							f"• Las credenciales comprometidas pueden ser usadas para escalar el ataque a otros sistemas\n\n"
							f"💡 SOLUCIÓN:\n"
							f"1. Elimina inmediatamente el secreto del código\n"
							f"2. Rota/regenera la credencial comprometida en el servicio correspondiente\n"
							f"3. Usa variables de entorno (os.getenv, process.env, etc.)\n"
							f"4. Considera usar un gestor de secretos (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault)\n"
							f"5. Nunca subas archivos .env a control de versiones\n"
							f"6. Agrega .env a .gitignore"
						),
						severity=Severity.CRITICAL,
						line=line_num,
						col=match.start(),
						code_snippet=line.strip(),
						recommendation=(
							"🔒 REMEDIACIÓN INMEDIATA:\n"
							"1. Mueve el secreto a una variable de entorno\n"
							"2. Regenera la credencial comprometida\n"
							"3. Revisa el historial de Git y elimina el secreto de commits anteriores\n"
							"4. Implementa un gestor de secretos para producción\n"
							"5. Configura alertas para detectar futuros secretos en commits"
						)
					))
		
		# Buscar strings que parecen secretos
		strings = parser.get_string_literals()
		for string_info in strings:
			value = string_info.get('value', '')
			if len(value) > 10:  # Solo strings largos
				for pattern, title in self.value_patterns:
					if re.match(pattern, value):
						findings.append(self.create_finding(
							title=title,
							description=f"Se encontró un posible {title.lower()} en el código.",
							severity=Severity.HIGH,
							line=string_info.get('line', 0),
							col=string_info.get('col', 0),
							code_snippet=f'"{value[:50]}..."',
							recommendation="Verifica que este valor no sea un secreto. Si lo es, muévelo a variables de entorno."
						))
						break
		
		return findings

