"""
Scanner de timing attacks y vulnerabilidades relacionadas con tiempo
"""
import time
from typing import List, Dict, Any
from ..base import BaseScanner, Severity
import requests
import statistics


class TimingScanner(BaseScanner):
	"""Escanea vulnerabilidades relacionadas con timing attacks"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
	
	def scan(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
		"""
		Escanea vulnerabilidades de timing
		
		Args:
			endpoint: Información del endpoint
		
		Returns:
			Lista de vulnerabilidades encontradas
		"""
		findings = []
		url = endpoint.get('url', '')
		forms = endpoint.get('forms', [])
		
		# Buscar formularios de login
		for form in forms:
			form_url = form.get('action', url)
			method = form.get('method', 'POST')
			fields = form.get('fields', [])
			
			# Buscar campos de usuario/password
			username_field = None
			password_field = None
			
			for field in fields:
				field_name = field.get('name', '').lower()
				if 'user' in field_name or 'email' in field_name or 'login' in field_name:
					username_field = field.get('name', '')
				if 'pass' in field_name:
					password_field = field.get('name', '')
			
			if username_field and password_field:
				# Probar timing attack en login
				result = self._test_timing_attack(form_url, method, username_field, password_field)
				if result:
					findings.append(result)
		
		return findings
	
	def _test_timing_attack(self, url: str, method: str, username_field: str, password_field: str) -> Dict[str, Any]:
		"""
		Prueba timing attack en login
		
		Args:
			url: URL del formulario
			method: Método HTTP
			username_field: Nombre del campo de usuario
			password_field: Nombre del campo de contraseña
		
		Returns:
			Hallazgo si se detecta vulnerabilidad
		"""
		# Usuario existente vs no existente
		existing_user = "admin"
		non_existing_user = "nonexistentuser12345"
		
		# Medir tiempos de respuesta
		existing_times = []
		non_existing_times = []
		
		for _ in range(5):  # Múltiples pruebas para promediar
			# Usuario existente
			data_existing = {username_field: existing_user, password_field: "wrongpassword"}
			start = time.time()
			try:
				if method.upper() == 'POST':
					requests.post(url, data=data_existing, timeout=10)
				else:
					requests.get(url, params=data_existing, timeout=10)
			except Exception:
				pass
			existing_times.append(time.time() - start)
			
			# Usuario no existente
			data_non_existing = {username_field: non_existing_user, password_field: "wrongpassword"}
			start = time.time()
			try:
				if method.upper() == 'POST':
					requests.post(url, data=data_non_existing, timeout=10)
				else:
					requests.get(url, params=data_non_existing, timeout=10)
			except Exception:
				pass
			non_existing_times.append(time.time() - start)
		
		# Calcular diferencia promedio
		avg_existing = statistics.mean(existing_times) if existing_times else 0
		avg_non_existing = statistics.mean(non_existing_times) if non_existing_times else 0
		
		# Si hay diferencia significativa (> 10%), puede ser vulnerable
		if avg_existing > 0 and avg_non_existing > 0:
			diff_percent = abs(avg_existing - avg_non_existing) / max(avg_existing, avg_non_existing) * 100
			
			if diff_percent > 10:
				return self.create_finding(
					title="Potential Timing Attack Vulnerability",
					description=f"Se detectó una diferencia significativa en los tiempos de respuesta entre usuarios existentes y no existentes ({diff_percent:.1f}%), lo cual puede permitir enumeración de usuarios.",
					severity=Severity.MEDIUM,
					url=url,
					evidence=f"Diferencia de tiempo: {diff_percent:.1f}%",
					recommendation="Implementa tiempos de respuesta constantes para prevenir timing attacks. No reveles si un usuario existe o no."
				)
		
		return None

