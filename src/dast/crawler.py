"""
Crawler web para descubrir endpoints y parámetros
"""
import re
from typing import List, Dict, Set, Optional, Any
from urllib.parse import urljoin, urlparse, parse_qs
import requests
from bs4 import BeautifulSoup
from .bypass_403 import Bypass403


class WebCrawler:
	"""Crawler para descubrir endpoints y parámetros de una aplicación web"""
	
	def __init__(self, base_url: str, max_depth: int = 5, timeout: int = 30):
		"""
		Inicializa el crawler
		
		Args:
			base_url: URL base de la aplicación
			max_depth: Profundidad máxima de crawling
			timeout: Timeout para requests
		"""
		self.base_url = base_url.rstrip('/')
		self.max_depth = max_depth
		self.timeout = timeout
		self.visited: Set[str] = set()
		self.endpoints: List[Dict[str, Any]] = []
		self.session = requests.Session()
		self.session.headers.update({
			'User-Agent': 'SentinelCore/1.0'
		})
		self.bypass_403 = Bypass403(timeout=timeout)
	
	def crawl(self) -> List[Dict[str, Any]]:
		"""
		Inicia el crawling de la aplicación
		
		Returns:
			Lista de endpoints descubiertos
		"""
		self._crawl_url(self.base_url, depth=0)
		return self.endpoints
	
	def _crawl_url(self, url: str, depth: int) -> None:
		"""
		Crawlea una URL recursivamente
		
		Args:
			url: URL a crawlear
			depth: Profundidad actual
		"""
		if depth > self.max_depth or url in self.visited:
			return
		
		self.visited.add(url)
		
		try:
			response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
			
			# Manejar diferentes códigos de estado
			if response.status_code == 200:
				# Extraer información de la página
				endpoint_info = self._extract_endpoint_info(url, response)
				self.endpoints.append(endpoint_info)
				
				# Si no hemos alcanzado la profundidad máxima, seguir links
				if depth < self.max_depth:
					links = self._extract_links(response.text, url)
					for link in links:
						if link not in self.visited:
							self._crawl_url(link, depth + 1)
			elif response.status_code == 403:
				# Error 403: Forbidden - Intentar bypass completo
				bypass_results = self.bypass_403.attempt_bypass(url)
				
				endpoint_info = {
					'url': url,
					'method': 'GET',
					'status_code': 403,
					'protected': True,
					'note': 'Access forbidden - may require authentication or have WAF protection',
					'bypass_attempted': True,
					'bypass_successful': len(bypass_results['successful_bypasses']) > 0,
					'bypass_results': bypass_results
				}
				
				# Si se encontraron paths accesibles, agregarlos también
				if bypass_results['accessible_paths']:
					for accessible_path in bypass_results['accessible_paths']:
						try:
							accessible_response = self.session.get(accessible_path, timeout=self.timeout, allow_redirects=True)
							if accessible_response.status_code == 200:
								accessible_endpoint = self._extract_endpoint_info(accessible_path, accessible_response)
								accessible_endpoint['bypass_source'] = url
								accessible_endpoint['bypass_technique'] = '403_bypass'
								self.endpoints.append(accessible_endpoint)
								
								# Continuar crawling desde paths accesibles
								if depth < self.max_depth:
									links = self._extract_links(accessible_response.text, accessible_path)
									for link in links:
										if link not in self.visited:
											self._crawl_url(link, depth + 1)
						except Exception:
							continue
				
				self.endpoints.append(endpoint_info)
			elif response.status_code == 401:
				# Error 401: Unauthorized - Registrar como endpoint que requiere autenticación
				endpoint_info = {
					'url': url,
					'method': 'GET',
					'status_code': 401,
					'protected': True,
					'note': 'Requires authentication'
				}
				self.endpoints.append(endpoint_info)
			elif response.status_code in [301, 302, 307, 308]:
				# Redirecciones - seguir si es posible
				redirect_url = response.headers.get('Location', '')
				if redirect_url:
					absolute_redirect = urljoin(url, redirect_url)
					if absolute_redirect not in self.visited and depth < self.max_depth:
						self._crawl_url(absolute_redirect, depth + 1)
		
		except requests.exceptions.RequestException as e:
			# Registrar errores de conexión pero continuar
			endpoint_info = {
				'url': url,
				'method': 'GET',
				'status_code': 0,
				'error': str(e)[:100],
				'note': 'Connection error'
			}
			self.endpoints.append(endpoint_info)
		except Exception:
			# Continuar con otras URLs si una falla
			pass
	
	def _extract_endpoint_info(self, url: str, response: requests.Response) -> Dict[str, Any]:
		"""
		Extrae información de un endpoint
		
		Args:
			url: URL del endpoint
			response: Respuesta HTTP
		
		Returns:
			Dict con información del endpoint
		"""
		parsed_url = urlparse(url)
		params = parse_qs(parsed_url.query)
		
		# Extraer formularios
		forms = self._extract_forms(response.text, url)
		
		# Extraer parámetros de la URL
		url_params = list(params.keys())
		
		return {
			'url': url,
			'method': 'GET',
			'status_code': response.status_code,
			'headers': dict(response.headers),
			'url_params': url_params,
			'forms': forms,
			'content_type': response.headers.get('Content-Type', ''),
			'content_length': len(response.content)
		}
	
	def _extract_links(self, html: str, base_url: str) -> List[str]:
		"""
		Extrae todos los links de una página HTML
		
		Args:
			html: Contenido HTML
			base_url: URL base para resolver links relativos
		
		Returns:
			Lista de URLs absolutas
		"""
		links = set()
		
		try:
			soup = BeautifulSoup(html, 'html.parser')
			
			# Links en <a> tags
			for tag in soup.find_all('a', href=True):
				href = tag['href']
				absolute_url = urljoin(base_url, href)
				if self._is_same_domain(absolute_url):
					links.add(absolute_url)
			
			# Links en formularios
			for form in soup.find_all('form', action=True):
				action = form['action']
				absolute_url = urljoin(base_url, action)
				if self._is_same_domain(absolute_url):
					links.add(absolute_url)
		
		except Exception:
			pass
		
		# También buscar URLs en el texto usando regex
		url_pattern = re.compile(r'https?://[^\s<>"\'{}|\\^`\[\]]+')
		for match in url_pattern.finditer(html):
			url = match.group(0)
			if self._is_same_domain(url):
				links.add(url)
		
		return list(links)
	
	def _extract_forms(self, html: str, base_url: str) -> List[Dict[str, Any]]:
		"""
		Extrae formularios de una página HTML
		
		Args:
			html: Contenido HTML
			base_url: URL base
		
		Returns:
			Lista de formularios con sus campos
		"""
		forms = []
		
		try:
			soup = BeautifulSoup(html, 'html.parser')
			
			for form in soup.find_all('form'):
				action = form.get('action', '')
				method = form.get('method', 'GET').upper()
				form_url = urljoin(base_url, action)
				
				# Extraer campos del formulario
				fields = []
				for input_tag in form.find_all(['input', 'textarea', 'select']):
					field_name = input_tag.get('name', '')
					field_type = input_tag.get('type', 'text')
					if field_name:
						fields.append({
							'name': field_name,
							'type': field_type
						})
				
				forms.append({
					'action': form_url,
					'method': method,
					'fields': fields
				})
		
		except Exception:
			pass
		
		return forms
	
	def _is_same_domain(self, url: str) -> bool:
		"""
		Verifica si una URL pertenece al mismo dominio
		
		Args:
			url: URL a verificar
		
		Returns:
			True si es del mismo dominio
		"""
		try:
			base_domain = urlparse(self.base_url).netloc
			url_domain = urlparse(url).netloc
			return base_domain == url_domain or url_domain == ''
		except Exception:
			return False

