"""
Detector de debilidades criptográficas
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class CryptoWeaknessDetector(BaseDetector):
	"""Detecta uso de criptografía débil o insegura"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Algoritmos criptográficos débiles o deprecados
		self.weak_algorithms = {
			'MD5': 'Algoritmo de hash débil, vulnerable a colisiones',
			'SHA1': 'Algoritmo de hash débil, vulnerable a colisiones',
			'DES': 'Algoritmo de cifrado débil, clave muy corta',
			'3DES': 'Algoritmo de cifrado débil, deprecado',
			'RC4': 'Algoritmo de cifrado inseguro',
			'MD4': 'Algoritmo de hash muy débil',
			'MD2': 'Algoritmo de hash muy débil',
		}
		
		# Funciones criptográficas
		self.crypto_functions = [
			'hashlib.md5', 'hashlib.sha1', 'hashlib.sha',
			'Crypto.Cipher.DES', 'Crypto.Cipher.ARC4',
			'MessageDigest.getInstance("MD5")',
			'MessageDigest.getInstance("SHA-1")',
			'md5(', 'sha1(', 'md5_file', 'sha1_file',
			'openssl_digest.*md5', 'openssl_digest.*sha1'
		]
		
		# Algoritmos seguros recomendados
		self.secure_algorithms = ['SHA256', 'SHA512', 'SHA-3', 'AES', 'ChaCha20', 'Ed25519']
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta uso de criptografía débil"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar uso de algoritmos débiles
		for line_num, line in enumerate(lines, 1):
			for func_pattern in self.crypto_functions:
				if func_pattern.lower() in line.lower():
					# Verificar si es un algoritmo débil
					for weak_alg, description in self.weak_algorithms.items():
						if weak_alg.lower() in line.lower():
							findings.append(self.create_finding(
								title=f"🚨 Criptografía Débil - Uso de {weak_alg}",
								description=(
									f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {weak_alg}, un algoritmo criptográfico débil.\n\n"
									f"📋 DETALLES:\n"
									f"• Ubicación: Línea {line_num}\n"
									f"• Algoritmo: {weak_alg}\n"
									f"• Problema: {description}\n"
									f"• Riesgo: ALTO - Vulnerable a ataques\n\n"
									f"🔍 IMPACTO:\n"
									f"• {weak_alg} es vulnerable a colisiones o es débil\n"
									f"• Los atacantes pueden generar hashes idénticos\n"
									f"• En autenticación, permite bypass de login\n"
									f"• En integridad, permite modificar datos sin detección\n"
									f"• En cifrado, permite descifrado más fácil\n\n"
									f"💥 EJEMPLO DE ATAQUE:\n"
									f"MD5 y SHA1 son vulnerables a colisiones:\n"
									f"  Dos archivos diferentes pueden tener el mismo hash\n"
									f"  Un atacante puede crear un archivo malicioso con el mismo hash\n"
									f"  La verificación de integridad falla\n\n"
									f"💡 SOLUCIÓN:\n"
									f"1. Reemplaza {weak_alg} con algoritmos modernos\n"
									f"2. Para hashing: Usa SHA-256, SHA-512 o SHA-3\n"
									f"3. Para cifrado: Usa AES-256, ChaCha20\n"
									f"4. Para firmas: Usa Ed25519, RSA-2048+\n"
									f"5. Para passwords: Usa bcrypt, argon2, scrypt\n"
									f"6. Actualiza librerías criptográficas regularmente"
								),
								severity=Severity.HIGH,
								line=line_num,
								col=0,
								code_snippet=line.strip(),
								recommendation=(
									f"🔒 REMEDIACIÓN:\n"
									f"❌ MAL: hashlib.md5(data).hexdigest()\n"
									f"✅ BIEN: hashlib.sha256(data).hexdigest()\n\n"
									f"❌ MAL: Crypto.Cipher.DES.new(key)\n"
									f"✅ BIEN: Crypto.Cipher.AES.new(key, AES.MODE_GCM)\n\n"
									f"Para passwords:\n"
									f"❌ MAL: hashlib.sha256(password).hexdigest()\n"
									f"✅ BIEN: bcrypt.hashpw(password, bcrypt.gensalt())"
								)
							))
							break
			
			# Buscar uso de random() para criptografía
			if re.search(r'random\.(random|randint|choice)', line, re.IGNORECASE):
				if 'crypto' in line.lower() or 'secret' in line.lower() or 'key' in line.lower():
					findings.append(self.create_finding(
						title="🚨 Criptografía Débil - Uso de Random No Criptográfico",
						description=(
							f"⚠️ VULNERABILIDAD CRÍTICA: Se detectó uso de random() no criptográfico para generar secretos.\n\n"
							f"📋 DETALLES:\n"
							f"• Ubicación: Línea {line_num}\n"
							f"• Función: random()\n"
							f"• Riesgo: CRÍTICO - Valores predecibles\n\n"
							f"🔍 IMPACTO:\n"
							f"• random() es predecible y NO es seguro para criptografía\n"
							f"• Los atacantes pueden predecir valores generados\n"
							f"• Compromete tokens, sesiones, claves\n"
							f"• Permite bypass de autenticación\n\n"
							f"💡 SOLUCIÓN:\n"
							f"1. Usa secrets (Python) o crypto.getRandomValues() (JS)\n"
							f"2. Usa os.urandom() para bytes aleatorios\n"
							f"3. NUNCA uses random() para criptografía\n"
							f"4. Usa librerías criptográficas apropiadas"
						),
						severity=Severity.CRITICAL,
						line=line_num,
						col=0,
						code_snippet=line.strip(),
						recommendation=(
							"🔒 REMEDIACIÓN:\n"
							"❌ MAL: import random; key = random.randint(0, 1000000)\n"
							"✅ BIEN: import secrets; key = secrets.token_hex(32)\n\n"
							"❌ MAL: random.choice(chars)\n"
							"✅ BIEN: secrets.choice(chars)"
						)
					))
		
		return findings


