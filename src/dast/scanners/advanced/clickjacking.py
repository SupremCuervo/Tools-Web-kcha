"""
Scanner de Clickjacking
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests


class ClickjackingScanner(BaseScanner):
	"""Escanea falta de protección contra Clickjacking"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea falta de protección contra Clickjacking"""
		findings = []
		url = endpoint.get('url', '')
		
		try:
			response = requests.get(url, timeout=5)
			headers = response.headers
			
			# Verificar X-Frame-Options
			x_frame_options = headers.get('X-Frame-Options', '').lower()
			content_security_policy = headers.get('Content-Security-Policy', '')
			
			has_protection = False
			
			# X-Frame-Options válidos
			if x_frame_options in ['deny', 'sameorigin']:
				has_protection = True
			
			# CSP con frame-ancestors
			if 'frame-ancestors' in content_security_policy.lower():
				has_protection = True
			
			if not has_protection:
				findings.append(self.create_finding(
					title="🚨 Clickjacking - Falta de Protección X-Frame-Options",
					description=(
						f"⚠️ VULNERABILIDAD MEDIA: La página no tiene protección contra Clickjacking.\n\n"
						f"📋 DETALLES:\n"
						f"• URL: {url}\n"
						f"• Problema: Falta X-Frame-Options o CSP frame-ancestors\n"
						f"• Riesgo: MEDIO - Permite embedding en iframes maliciosos\n\n"
						f"🔍 IMPACTO:\n"
						f"• Los atacantes pueden embebar la página en un iframe\n"
						f"• Pueden superponer elementos maliciosos sobre la página\n"
						f"• Los usuarios pueden hacer clic en elementos ocultos\n"
						f"• Puede resultar en acciones no autorizadas\n"
						f"• Facilita ataques de phishing\n\n"
						f"💥 EJEMPLO DE ATAQUE:\n"
						f"Un atacante crea una página con:\n"
						f"  <iframe src=\"https://victim.com/transfer\"></iframe>\n"
						f"  <button style=\"position:absolute;top:100px;left:100px\">Click aquí</button>\n"
						f"El usuario cree que hace clic en el botón, pero en realidad hace clic en la página embebida\n\n"
						f"💡 SOLUCIÓN:\n"
						f"1. Agrega header X-Frame-Options: DENY o SAMEORIGIN\n"
						f"2. O usa CSP: Content-Security-Policy: frame-ancestors 'none'\n"
						f"3. Para permitir embedding solo desde tu dominio: frame-ancestors 'self'\n"
						f"4. Implementa en todas las páginas sensibles"
					),
					severity=Severity.MEDIUM,
					url=url,
					evidence="Falta X-Frame-Options o CSP frame-ancestors",
					recommendation="Agrega header X-Frame-Options: DENY o CSP frame-ancestors para prevenir clickjacking."
				))
		
		except Exception:
			pass
		
		return findings

