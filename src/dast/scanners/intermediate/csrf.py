"""
Scanner de CSRF (Cross-Site Request Forgery)
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests


class CSRFScanner(BaseScanner):
	"""Escanea falta de protección CSRF"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea falta de protección CSRF"""
		findings = []
		url = endpoint.get('url', '')
		forms = endpoint.get('forms', [])
		
		# Buscar formularios que modifican estado (POST, PUT, DELETE)
		for form in forms:
			method = form.get('method', 'GET').upper()
			
			if method in ['POST', 'PUT', 'DELETE', 'PATCH']:
				form_url = form.get('action', url)
				fields = form.get('fields', [])
				
				# Verificar si tiene token CSRF
				has_csrf_token = False
				csrf_field_names = ['csrf_token', 'csrfmiddlewaretoken', '_token', 'authenticity_token', 'csrf']
				
				for field in fields:
					field_name = field.get('name', '').lower()
					if any(csrf_name in field_name for csrf_name in csrf_field_names):
						has_csrf_token = True
						break
				
				# Verificar headers CSRF
				has_csrf_header = False
				try:
					response = requests.get(form_url, timeout=5)
					headers = response.headers
					
					csrf_headers = ['X-CSRF-Token', 'X-CSRFToken', 'X-XSRF-Token', 'Csrf-Token']
					has_csrf_header = any(header in headers for header in csrf_headers)
				except Exception:
					pass
				
				if not has_csrf_token and not has_csrf_header:
					findings.append(self.create_finding(
						title="🚨 CSRF (Cross-Site Request Forgery) - Falta de Protección",
						description=(
							f"⚠️ VULNERABILIDAD MEDIA: El formulario {method} en {form_url} no tiene protección CSRF visible.\n\n"
							f"📋 DETALLES:\n"
							f"• URL: {form_url}\n"
							f"• Método: {method}\n"
							f"• Riesgo: MEDIO - Permite acciones no autorizadas\n\n"
							f"🔍 IMPACTO:\n"
							f"• Los atacantes pueden hacer que usuarios autenticados ejecuten acciones\n"
							f"• Cambio de contraseñas, transferencias, modificaciones\n"
							f"• Violación de integridad de datos\n\n"
							f"💡 SOLUCIÓN:\n"
							f"1. Implementa tokens CSRF en todos los formularios\n"
							f"2. Valida tokens en el servidor\n"
							f"3. Usa SameSite cookies\n"
							f"4. Verifica headers Origin/Referer"
						),
						severity=Severity.MEDIUM,
						url=form_url,
						evidence=f"Método: {method}, Sin token CSRF visible",
						recommendation="Implementa protección CSRF usando tokens o validación de headers."
					))
		
		return findings


