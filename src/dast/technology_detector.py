"""
Detector de tecnologías y frameworks usados en aplicaciones web
Útil para hackers: identifica tecnologías para ataques dirigidos
"""
import requests
from typing import Dict, List, Any, Optional
from bs4 import BeautifulSoup
import re


class TechnologyDetector:
	"""Detecta tecnologías, frameworks y componentes de una aplicación web"""
	
	def __init__(self):
		"""Inicializa el detector de tecnologías"""
		# Patrones para detectar tecnologías
		self.technology_patterns = {
			# Frameworks JavaScript
			'React': [
				r'react[.-]?(\d+\.\d+\.\d+)?',
				r'__REACT_DEVTOOLS',
				r'data-reactroot',
				r'React\.createElement'
			],
			'Vue.js': [
				r'vue[.-]?(\d+\.\d+\.\d+)?',
				r'__VUE__',
				r'v-if|v-for|v-model',
				r'vue\.js'
			],
			'Angular': [
				r'angular[.-]?(\d+\.\d+\.\d+)?',
				r'ng-app|ng-controller',
				r'@angular',
				r'angular\.js'
			],
			'jQuery': [
				r'jquery[.-]?(\d+\.\d+\.\d+)?',
				r'\$\(|jQuery\(',
				r'jquery\.min\.js'
			],
			
			# Frameworks Backend
			'Django': [
				r'csrfmiddlewaretoken',
				r'django',
				r'__admin__'
			],
			'Flask': [
				r'flask',
				r'werkzeug'
			],
			'Laravel': [
				r'laravel_session',
				r'_token',
				r'laravel'
			],
			'Rails': [
				r'rails',
				r'csrf-token',
				r'action_cable'
			],
			'Express': [
				r'express',
				r'connect\.sid'
			],
			
			# CMS
			'WordPress': [
				r'wp-content|wp-includes',
				r'wp-json',
				r'wordpress',
				r'/wp-admin/'
			],
			'Drupal': [
				r'drupal',
				r'sites/all',
				r'/user/login'
			],
			'Joomla': [
				r'joomla',
				r'/administrator/',
				r'option=com_'
			],
			
			# Servidores Web
			'Apache': [
				r'Apache/(\d+\.\d+)',
				r'Server: Apache'
			],
			'Nginx': [
				r'nginx/(\d+\.\d+)',
				r'Server: nginx'
			],
			'IIS': [
				r'Microsoft-IIS/(\d+)',
				r'Server: Microsoft-IIS',
				r'X-Powered-By: ASP.NET'
			],
			
			# Bases de datos (por headers y errores)
			'MySQL': [
				r'mysql',
				r'MySQL',
				r'Access denied for user.*MySQL'
			],
			'PostgreSQL': [
				r'postgresql',
				r'PostgreSQL',
				r'pg_'
			],
			'MongoDB': [
				r'mongodb',
				'MongoDB',
				r'mongoose'
			],
			
			# Cloud Providers
			'AWS': [
				r'aws',
				r'amazonaws\.com',
				r'X-Amz-',
				r'EC2'
			],
			'Azure': [
				r'azure',
				r'\.azurewebsites\.net',
				r'X-AspNet-Version'
			],
			'Google Cloud': [
				r'googlecloud',
				r'\.appspot\.com',
				r'GCE'
			],
			
			# CDN
			'Cloudflare': [
				r'cloudflare',
				r'cf-ray',
				r'__cfduid',
				r'server: cloudflare'
			],
			'Akamai': [
				r'akamai',
				r'X-Akamai'
			],
			
			# Otras tecnologías
			'PHP': [
				r'PHP/(\d+\.\d+)',
				r'X-Powered-By: PHP',
				r'\.php\?'
			],
			'Node.js': [
				r'node',
				r'X-Powered-By: Express',
				r'nodejs'
			],
			'.NET': [
				r'\.NET',
				r'ASP\.NET',
				r'X-AspNet-Version',
				r'\.aspx'
			],
			'Java': [
				r'java',
				r'JSP',
				r'\.jsp',
				r'Tomcat',
				r'JBoss'
			]
		}
		
		# Headers que revelan información
		self.info_headers = [
			'Server',
			'X-Powered-By',
			'X-AspNet-Version',
			'X-Runtime',
			'X-Version',
			'X-Framework'
		]
	
	def detect(self, url: str, use_advanced: bool = True) -> Dict[str, Any]:
		"""
		Detecta tecnologías usadas en una URL
		
		Args:
			url: URL a analizar
			use_advanced: Si True, usa análisis avanzado completo
			
		Returns:
			Dict con tecnologías detectadas y información útil
		"""
		results = {
			'url': url,
			'technologies': [],
			'frameworks': [],
			'server_info': {},
			'database_hints': [],
			'cloud_provider': None,
			'cdn': None,
			'cms': None,
			'version_info': {},
			'useful_info': [],
			'recommendations': []
		}
		
		try:
			response = requests.get(url, timeout=10, allow_redirects=True)
			
			# Analizar headers
			headers_info = self._analyze_headers(response.headers)
			results.update(headers_info)
			
			# Analizar contenido HTML
			if 'text/html' in response.headers.get('Content-Type', ''):
				html_info = self._analyze_html(response.text, url)
				results['technologies'].extend(html_info.get('technologies', []))
				results['frameworks'].extend(html_info.get('frameworks', []))
				results['cms'] = html_info.get('cms')
				results['version_info'].update(html_info.get('version_info', {}))
			
			# Analizar URLs y paths
			url_info = self._analyze_urls(url, response.text)
			results['useful_info'].extend(url_info)
			
			# Si se solicita análisis avanzado, usar AdvancedLinkAnalyzer
			if use_advanced:
				try:
					from .advanced_link_analyzer import AdvancedLinkAnalyzer
					advanced_analyzer = AdvancedLinkAnalyzer(timeout=10)
					advanced_results = advanced_analyzer.analyze_comprehensive(url)
					
					# Combinar resultados
					results['subdomains'] = advanced_results.get('subdomains', [])
					results['api_endpoints'] = advanced_results.get('api_endpoints', [])
					results['backup_files'] = advanced_results.get('backup_files', [])
					results['config_files'] = advanced_results.get('config_files', [])
					results['source_code_exposed'] = advanced_results.get('source_code_exposed', [])
					results['error_pages'] = advanced_results.get('error_pages', [])
					results['robots_txt'] = advanced_results.get('robots_txt', {})
					results['sitemap_info'] = advanced_results.get('sitemap_info', {})
					results['js_endpoints'] = advanced_results.get('js_endpoints', [])
					results['technology_versions'].update(advanced_results.get('technology_versions', {}))
					
					# Agregar recomendaciones avanzadas
					results['recommendations'].extend(advanced_results.get('recommendations', []))
				except Exception as e:
					print(f"[DEBUG] Error en análisis avanzado: {e}")
			
			# Generar recomendaciones básicas para hackers
			basic_recommendations = self._generate_recommendations(results)
			results['recommendations'].extend(basic_recommendations)
			
		except Exception as e:
			results['error'] = str(e)
		
		return results
	
	def _analyze_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
		"""Analiza headers HTTP para detectar tecnologías"""
		info = {
			'server_info': {},
			'technologies': [],
			'version_info': {}
		}
		
		for header_name, header_value in headers.items():
			header_lower = header_name.lower()
			value_lower = header_value.lower()
			
			# Detectar servidor web
			if header_lower == 'server':
				info['server_info']['server'] = header_value
				
				# Extraer versión si está disponible
				version_match = re.search(r'/(\d+\.\d+)', header_value)
				if version_match:
					info['version_info']['server_version'] = version_match.group(1)
			
			# Detectar tecnologías por headers
			if header_lower == 'x-powered-by':
				info['technologies'].append(header_value)
				info['version_info']['powered_by'] = header_value
			
			# Detectar frameworks específicos
			if 'django' in value_lower:
				info['technologies'].append('Django')
			if 'flask' in value_lower:
				info['technologies'].append('Flask')
			if 'express' in value_lower:
				info['technologies'].append('Express')
			if 'php' in value_lower:
				version_match = re.search(r'php/(\d+\.\d+)', value_lower)
				if version_match:
					info['technologies'].append(f"PHP {version_match.group(1)}")
					info['version_info']['php_version'] = version_match.group(1)
			
			# Detectar Cloudflare
			if 'cloudflare' in value_lower or header_lower == 'cf-ray':
				info['technologies'].append('Cloudflare')
			
			# Detectar AWS
			if 'aws' in value_lower or 'amazon' in value_lower:
				info['technologies'].append('AWS')
		
		return info
	
	def _analyze_html(self, html: str, url: str) -> Dict[str, Any]:
		"""Analiza HTML para detectar tecnologías"""
		info = {
			'technologies': [],
			'frameworks': [],
			'cms': None,
			'version_info': {}
		}
		
		soup = BeautifulSoup(html, 'html.parser')
		
		# Buscar en scripts
		for script in soup.find_all('script', src=True):
			src = script.get('src', '')
			
			# Detectar frameworks JavaScript
			if 'react' in src.lower():
				info['frameworks'].append('React')
				version = re.search(r'react[.-]?(\d+\.\d+\.\d+)', src)
				if version:
					info['version_info']['react_version'] = version.group(1)
			
			if 'vue' in src.lower():
				info['frameworks'].append('Vue.js')
			
			if 'angular' in src.lower():
				info['frameworks'].append('Angular')
			
			if 'jquery' in src.lower():
				info['frameworks'].append('jQuery')
				version = re.search(r'jquery[.-]?(\d+\.\d+\.\d+)', src)
				if version:
					info['version_info']['jquery_version'] = version.group(1)
		
		# Buscar en atributos HTML
		html_str = str(soup)
		
		# Detectar WordPress
		if 'wp-content' in html_str or 'wp-includes' in html_str:
			info['cms'] = 'WordPress'
			info['technologies'].append('WordPress')
		
		# Detectar Drupal
		if 'drupal' in html_str.lower():
			info['cms'] = 'Drupal'
			info['technologies'].append('Drupal')
		
		# Detectar Joomla
		if 'joomla' in html_str.lower() or 'option=com_' in html_str:
			info['cms'] = 'Joomla'
			info['technologies'].append('Joomla')
		
		# Buscar meta tags con información
		for meta in soup.find_all('meta'):
			name = meta.get('name', '').lower()
			content = meta.get('content', '')
			
			if 'generator' in name:
				info['technologies'].append(content)
				info['version_info']['generator'] = content
		
		return info
	
	def _analyze_urls(self, base_url: str, html: str) -> List[str]:
		"""Analiza URLs y paths útiles para hackers"""
		useful_info = []
		
		# Paths comunes a buscar
		common_paths = [
			'/admin', '/administrator', '/wp-admin', '/phpmyadmin',
			'/api', '/api/v1', '/api/v2', '/swagger', '/api-docs',
			'/.git', '/.env', '/config', '/backup', '/backups',
			'/test', '/dev', '/staging', '/debug',
			'/robots.txt', '/sitemap.xml', '/.well-known',
			'/login', '/signin', '/register', '/signup'
		]
		
		# Buscar enlaces a estos paths
		for path in common_paths:
			if path in html.lower():
				useful_info.append(f"Posible path encontrado: {path}")
		
		# Buscar URLs de API
		api_patterns = [
			r'/api/[a-z0-9/_-]+',
			r'/v\d+/[a-z0-9/_-]+',
			r'/rest/[a-z0-9/_-]+'
		]
		
		for pattern in api_patterns:
			matches = re.findall(pattern, html, re.IGNORECASE)
			for match in matches[:5]:  # Limitar a 5
				useful_info.append(f"Endpoint API encontrado: {match}")
		
		return useful_info
	
	def _generate_recommendations(self, results: Dict[str, Any]) -> List[str]:
		"""Genera recomendaciones útiles para hackers basadas en tecnologías detectadas"""
		recommendations = []
		
		# Recomendaciones basadas en tecnologías
		if 'WordPress' in results.get('technologies', []):
			recommendations.append("WordPress detectado: Buscar plugins vulnerables, wp-admin, xmlrpc.php")
			recommendations.append("Probar: /wp-admin/, /wp-login.php, /wp-content/uploads/")
		
		if 'Django' in results.get('technologies', []):
			recommendations.append("Django detectado: Buscar /admin/, /api/, debug=True en producción")
			recommendations.append("Probar: /admin/, /api/v1/, /static/admin/")
		
		if 'PHP' in str(results.get('technologies', [])):
			recommendations.append("PHP detectado: Buscar LFI/RFI, archivos .php expuestos")
			recommendations.append("Probar: /index.php, /config.php, /phpinfo.php")
		
		if 'React' in results.get('frameworks', []):
			recommendations.append("React detectado: Buscar endpoints de API, tokens en localStorage")
			recommendations.append("Revisar: Network tab para endpoints, source maps expuestos")
		
		# Recomendaciones basadas en servidor
		server = results.get('server_info', {}).get('server', '')
		if 'Apache' in server:
			recommendations.append("Apache detectado: Verificar .htaccess, mod_rewrite, directory listing")
		if 'nginx' in server.lower():
			recommendations.append("Nginx detectado: Verificar configuración, archivos estáticos")
		
		# Recomendaciones generales
		if results.get('cms'):
			recommendations.append(f"CMS detectado ({results['cms']}): Buscar vulnerabilidades específicas del CMS")
		
		if results.get('version_info'):
			recommendations.append("Versiones detectadas: Buscar CVEs específicos de estas versiones")
		
		return recommendations

