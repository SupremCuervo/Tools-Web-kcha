"""
Detector de uso de Random No Criptográfico
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class InsecureRandomDetector(BaseDetector):
	"""Detecta uso de funciones random no criptográficas para seguridad"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones random no criptográficas
		self.insecure_random = [
			'random.random', 'random.randint', 'random.choice',
			'random.uniform', 'random.shuffle', 'Math.random',
			'rand()', 'randint', 'Random()', 'new Random()'
		]
		
		# Funciones seguras
		self.secure_random = [
			'secrets', 'os.urandom', 'crypto.getRandomValues',
			'SecureRandom', 'System.Security.Cryptography.RandomNumberGenerator'
		]
		
		# Contextos donde random inseguro es peligroso
		self.security_contexts = [
			'token', 'session', 'key', 'secret', 'password',
			'nonce', 'salt', 'iv', 'crypto', 'encrypt', 'sign'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta uso de random inseguro"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar uso de random inseguro
		for line_num, line in enumerate(lines, 1):
			for insecure_func in self.insecure_random:
				if insecure_func.lower() in line.lower():
					# Verificar si está en contexto de seguridad
					is_security_context = any(context in line.lower() for context in self.security_contexts)
					
					if is_security_context:
						# Verificar si hay uso de función segura cerca
						has_secure = False
						start_line = max(0, line_num - 5)
						end_line = min(len(lines), line_num + 5)
						context = '\n'.join(lines[start_line:end_line])
						
						has_secure = any(secure_func.lower() in context.lower() for secure_func in self.secure_random)
						
						if not has_secure:
							findings.append(self.create_finding(
								title="🚨 Insecure Random - Uso de Random No Criptográfico para Seguridad",
								description=(
									f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó uso de {insecure_func} en contexto de seguridad.\n\n"
									f"📋 DETALLES:\n"
									f"• Ubicación: Línea {line_num}\n"
									f"• Función: {insecure_func}\n"
									f"• Riesgo: CRÍTICO - Valores predecibles\n\n"
									f"🔍 IMPACTO:\n"
									f"• {insecure_func} es predecible y NO es seguro para criptografía\n"
									f"• Los atacantes pueden predecir valores generados\n"
									f"• Compromete tokens, sesiones, claves, nonces\n"
									f"• Permite bypass de autenticación\n"
									f"• Facilita ataques de fuerza bruta\n\n"
									f"💥 EJEMPLO:\n"
									f"Si se genera un token con random:\n"
									f"  token = random.randint(1000, 9999)\n"
									f"Un atacante puede predecir o adivinar el token\n\n"
									f"💡 SOLUCIÓN:\n"
									f"1. Usa funciones criptográficamente seguras\n"
									f"2. Python: secrets.token_hex(), secrets.token_urlsafe()\n"
									f"3. JavaScript: crypto.getRandomValues()\n"
									f"4. Java: SecureRandom\n"
									f"5. .NET: RNGCryptoServiceProvider\n"
									f"6. NUNCA uses random() para seguridad"
								),
								severity=Severity.CRITICAL,
								line=line_num,
								col=0,
								code_snippet=line.strip(),
								recommendation=(
									"🔒 REMEDIACIÓN:\n"
									"❌ MAL: token = random.randint(1000, 9999)\n"
									"✅ BIEN: token = secrets.token_hex(16)\n\n"
									"❌ MAL: key = random.choice(chars)\n"
									"✅ BIEN: key = secrets.choice(chars)\n\n"
									"❌ MAL: salt = random.random()\n"
									"✅ BIEN: salt = os.urandom(16)"
								)
							))
		
		return findings

