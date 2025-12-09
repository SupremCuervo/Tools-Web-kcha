"""
Scanner de vulnerabilidades JWT
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
import base64
import json


class JWTScanner(BaseScanner):
	"""Escanea vulnerabilidades en tokens JWT"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea vulnerabilidades JWT"""
		findings = []
		url = endpoint.get('url', '')
		
		# Buscar tokens JWT en cookies y headers
		try:
			response = requests.get(url, timeout=5)
			
			# Verificar cookies
			for cookie in response.cookies:
				if 'jwt' in cookie.name.lower() or 'token' in cookie.name.lower():
					token = cookie.value
					vulns = self._analyze_jwt(token, url, f"Cookie: {cookie.name}")
					findings.extend(vulns)
			
			# Verificar headers de autorización
			auth_header = response.request.headers.get('Authorization', '')
			if auth_header.startswith('Bearer '):
				token = auth_header.replace('Bearer ', '')
				vulns = self._analyze_jwt(token, url, "Header: Authorization")
				findings.extend(vulns)
			
		except Exception:
			pass
		
		return findings
	
	def _analyze_jwt(self, token: str, url: str, location: str) -> List[Dict[str, Any]]:
		"""Analiza un token JWT en busca de vulnerabilidades"""
		findings = []
		
		try:
			parts = token.split('.')
			if len(parts) != 3:
				return findings
			
			# Decodificar header
			header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
			
			# Verificar algoritmo
			alg = header.get('alg', '')
			if alg == 'none' or alg == 'None':
				findings.append(self.create_finding(
					title="🚨 JWT - Algoritmo 'none' Permitido",
					description=(
						f"⚠️ VULNERABILIDAD CRÍTICA: El token JWT permite algoritmo 'none'.\n\n"
						f"📋 DETALLES:\n"
						f"• Ubicación: {location}\n"
						f"• Algoritmo: {alg}\n"
						f"• Riesgo: CRÍTICO - Permite falsificación de tokens\n\n"
						f"🔍 IMPACTO:\n"
						f"• Los atacantes pueden crear tokens válidos sin firma\n"
						f"• Acceso no autorizado completo\n"
						f"• Escalada de privilegios\n\n"
						f"💡 SOLUCIÓN:\n"
						f"1. NUNCA permitas algoritmo 'none'\n"
						f"2. Usa solo algoritmos seguros (RS256, ES256)\n"
						f"3. Valida siempre la firma del token\n"
						f"4. Verifica el algoritmo antes de procesar"
					),
					severity=Severity.CRITICAL,
					url=url,
					evidence=f"Algoritmo: {alg}",
					recommendation="Rechaza tokens con algoritmo 'none' y valida siempre la firma."
				))
			
			# Decodificar payload
			payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
			
			# Verificar exp (expiración)
			if 'exp' not in payload:
				findings.append(self.create_finding(
					title="🚨 JWT - Sin Expiración",
					description="El token JWT no tiene campo de expiración (exp).",
					severity=Severity.MEDIUM,
					url=url,
					evidence="Token sin campo 'exp'",
					recommendation="Implementa expiración en todos los tokens JWT."
				))
			
			# Verificar si usa algoritmo débil
			if alg in ['HS256'] and len(parts[2]) < 32:  # Firma muy corta
				findings.append(self.create_finding(
					title="🚨 JWT - Firma Débil",
					description="El token JWT parece usar una clave de firma débil.",
					severity=Severity.HIGH,
					url=url,
					evidence=f"Algoritmo: {alg}, Firma corta",
					recommendation="Usa claves de firma fuertes (mínimo 256 bits para HS256)."
				))
		
		except Exception:
			pass
		
		return findings


