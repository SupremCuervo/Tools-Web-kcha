"""
Scanner de Criptografía Débil
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
import ssl
import socket


class WeakCryptoScanner(BaseScanner):
	"""Escanea uso de criptografía débil en conexiones"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Protocolos y cifrados débiles
		self.weak_protocols = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
		self.weak_ciphers = ['RC4', 'DES', '3DES', 'MD5', 'SHA1']
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea criptografía débil"""
		findings = []
		url = endpoint.get('url', '')
		
		if not url.startswith('https://'):
			return findings
		
		try:
			# Extraer hostname y puerto
			from urllib.parse import urlparse
			parsed = urlparse(url)
			hostname = parsed.hostname
			port = parsed.port or 443
			
			# Verificar protocolo TLS
			context = ssl.create_default_context()
			with socket.create_connection((hostname, port), timeout=5) as sock:
				with context.wrap_socket(sock, server_hostname=hostname) as ssock:
					protocol = ssock.version()
					cipher = ssock.cipher()
					
					# Verificar protocolo débil
					if protocol in self.weak_protocols:
						findings.append(self.create_finding(
							title="🚨 Weak Cryptography - Protocolo TLS Débil",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: El servidor usa protocolo TLS débil ({protocol}).\n\n"
								f"📋 DETALLES:\n"
								f"• URL: {url}\n"
								f"• Protocolo: {protocol}\n"
								f"• Riesgo: ALTO - Vulnerable a ataques\n\n"
								f"🔍 IMPACTO:\n"
								f"• {protocol} es vulnerable a ataques conocidos\n"
								f"• POODLE, BEAST, CRIME, BREACH\n"
								f"• Descifrado de comunicaciones\n"
								f"• Man-in-the-Middle attacks\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Deshabilita {protocol}\n"
								f"2. Usa solo TLS 1.2 o superior (preferible TLS 1.3)\n"
								f"3. Configura el servidor para rechazar protocolos débiles"
							),
							severity=Severity.HIGH,
							url=url,
							evidence=f"Protocolo: {protocol}",
							recommendation=f"Deshabilita {protocol} y usa TLS 1.2 o superior."
						))
					
					# Verificar cifrado débil
					if cipher:
						cipher_name = cipher[0]
						if any(weak in cipher_name for weak in self.weak_ciphers):
							findings.append(self.create_finding(
								title="🚨 Weak Cryptography - Cifrado Débil",
								description=f"El servidor usa cifrado débil: {cipher_name}",
								severity=Severity.HIGH,
								url=url,
								evidence=f"Cifrado: {cipher_name}",
								recommendation="Configura el servidor para usar solo cifrados modernos y seguros."
							))
		
		except Exception:
			pass
		
		return findings

