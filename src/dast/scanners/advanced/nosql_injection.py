"""
Scanner de NoSQL Injection
"""
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
from urllib.parse import urlencode
import json


class NoSQLInjectionScanner(BaseScanner):
	"""Escanea vulnerabilidades de NoSQL Injection"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Payloads de NoSQL injection
		self.payloads = [
			# MongoDB
			{"$ne": "null"},
			{"$gt": ""},
			{"$regex": ".*"},
			{"$where": "1==1"},
			# Operadores lógicos
			{"$or": [{"username": "admin"}, {"password": {"$ne": ""}}]},
			{"$and": [{"username": "admin"}]},
		]
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""Escanea vulnerabilidades de NoSQL Injection"""
		findings = []
		url = endpoint.get('url', '')
		url_params = endpoint.get('url_params', [])
		forms = endpoint.get('forms', [])
		
		# Parámetros comunes que pueden ser vulnerables
		vulnerable_params = ['username', 'user', 'email', 'id', 'password', 'query', 'filter']
		
		# Probar parámetros de URL
		for param in url_params:
			if any(vp in param.lower() for vp in vulnerable_params):
				for payload in self.payloads:
					vulnerable = self._test_nosql(url, param, payload, 'GET')
					if vulnerable:
						findings.append(self.create_finding(
							title="🚨 NoSQL Injection - Consulta NoSQL Vulnerable",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: El parámetro '{param}' es vulnerable a NoSQL injection.\n\n"
								f"📋 DETALLES:\n"
								f"• Parámetro: {param}\n"
								f"• Payload: {json.dumps(payload)}\n"
								f"• Riesgo: ALTO - Permite bypass de autenticación y acceso no autorizado\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden modificar consultas NoSQL\n"
								f"• Bypass de autenticación\n"
								f"• Acceso no autorizado a datos\n"
								f"• Exposición de información sensible\n"
								f"• Posible escalada de privilegios\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una consulta MongoDB usa input del usuario:\n"
								f"  db.users.find({{username: req.body.username}})\n"
								f"Un atacante podría enviar:\n"
								f"  {{username: {{\"$ne\": null}}}}\n"
								f"Para obtener todos los usuarios\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Valida y sanitiza input antes de usarlo en consultas\n"
								f"2. Usa parámetros tipados en lugar de objetos dinámicos\n"
								f"3. Implementa whitelist de operadores permitidos\n"
								f"4. Deshabilita operadores peligrosos ($where, $regex complejos)\n"
								f"5. Usa ORMs que manejan esto automáticamente"
							),
							severity=Severity.HIGH,
							url=url,
							evidence=f"Parámetro: {param}, Payload: {json.dumps(payload)}",
							recommendation="Valida y sanitiza input, y usa parámetros tipados en consultas NoSQL."
						))
						break
		
		# Probar campos de formularios
		for form in forms:
			form_url = form.get('action', url)
			method = form.get('method', 'GET')
			fields = form.get('fields', [])
			
			for field in fields:
				field_name = field.get('name', '').lower()
				if any(vp in field_name for vp in vulnerable_params):
					for payload in self.payloads:
						vulnerable = self._test_nosql_form(form_url, method, field.get('name', ''), payload)
						if vulnerable:
							findings.append(self.create_finding(
								title="🚨 NoSQL Injection in Form",
								description=f"El campo '{field.get('name', '')}' es vulnerable a NoSQL injection.",
								severity=Severity.HIGH,
								url=form_url,
								evidence=f"Campo: {field.get('name', '')}, Payload: {json.dumps(payload)}",
								recommendation="Valida input de formularios antes de usarlo en consultas NoSQL."
							))
							break
		
		return findings
	
	def _test_nosql(self, url: str, param: str, payload: dict, method: str) -> bool:
		"""Prueba NoSQL injection en un parámetro"""
		try:
			if method.upper() == 'GET':
				# Para GET, enviar como JSON en query string (algunas APIs lo aceptan)
				params = {param: json.dumps(payload)}
				response = requests.get(url, params=params, timeout=5, allow_redirects=False)
			else:
				# Para POST, enviar como JSON
				headers = {'Content-Type': 'application/json'}
				data = {param: payload}
				response = requests.post(url, json=data, headers=headers, timeout=5, allow_redirects=False)
			
			# Indicadores de éxito
			indicators = ['admin', 'user', 'password', 'email', 'success', 'true']
			response_text = response.text.lower()
			
			# Si la respuesta cambia significativamente, puede ser vulnerable
			if response.status_code == 200:
				return any(indicator in response_text for indicator in indicators)
			
			return False
		except Exception:
			return False
	
	def _test_nosql_form(self, form_url: str, method: str, field_name: str, payload: dict) -> bool:
		"""Prueba NoSQL injection en un campo de formulario"""
		try:
			headers = {'Content-Type': 'application/json'}
			data = {field_name: payload}
			
			if method.upper() == 'POST':
				response = requests.post(form_url, json=data, headers=headers, timeout=5, allow_redirects=False)
			else:
				response = requests.get(form_url, params={field_name: json.dumps(payload)}, timeout=5, allow_redirects=False)
			
			indicators = ['admin', 'user', 'success', 'true']
			response_text = response.text.lower()
			return response.status_code == 200 and any(indicator in response_text for indicator in indicators)
		except Exception:
			return False

