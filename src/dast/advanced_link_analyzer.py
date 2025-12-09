"""
Analizador avanzado de links y tecnologías
Incluye todas las técnicas útiles para hackers
"""
import requests
import re
from typing import Dict, List, Any, Optional, Set
from urllib.parse import urljoin, urlparse, urlunparse
from bs4 import BeautifulSoup
import json
import time


class AdvancedLinkAnalyzer:
	"""Analizador avanzado con todas las técnicas de descubrimiento"""
	
	def __init__(self, timeout: int = 10):
		"""
		Inicializa el analizador avanzado
		
		Args:
			timeout: Timeout para requests
		"""
		self.timeout = timeout
		self.session = requests.Session()
		self.session.headers.update({
			'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
		})
		
		# Patrones de archivos de backup
		self.backup_patterns = [
			r'\.bak$', r'\.backup$', r'\.old$', r'\.orig$', r'\.save$',
			r'\.swp$', r'\.tmp$', r'\.temp$', r'~$', r'\.copy$',
			r'\.bak\.', r'\.old\.', r'_backup', r'_old', r'_copy',
			r'backup\.', r'old\.', r'copy\.'
		]
		
		# Archivos de configuración comunes
		self.config_files = [
			'.env', '.env.local', '.env.production', '.env.development',
			'config.php', 'config.inc.php', 'configuration.php',
			'config.json', 'config.yaml', 'config.yml',
			'config.xml', 'web.config', 'app.config',
			'settings.py', 'settings.json', 'settings.xml',
			'.htaccess', 'htaccess.txt', '.htpasswd',
			'wp-config.php', 'config.ini', 'config.cfg',
			'database.yml', 'database.json', 'db.json',
			'secrets.json', 'secrets.yaml', 'credentials.json',
			'aws-credentials', '.aws/credentials', '.git/config'
		]
		
		# Patrones de código fuente expuesto
		self.source_code_patterns = [
			r'\.git/', r'\.svn/', r'\.hg/',
			r'\.git/config', r'\.git/HEAD', r'\.git/index',
			r'source\.zip', r'src\.zip', r'code\.zip',
			r'\.gitignore', r'\.gitattributes',
			r'package\.json', r'composer\.json', r'requirements\.txt',
			r'pom\.xml', r'build\.gradle', r'Cargo\.toml'
		]
		
		# Subdominios comunes para enumeración
		self.common_subdomains = [
			'www', 'admin', 'administrator', 'api', 'api2', 'v1', 'v2',
			'dev', 'development', 'test', 'testing', 'staging', 'stage',
			'prod', 'production', 'live', 'secure', 'secure2',
			'mail', 'email', 'smtp', 'webmail', 'owa',
			'ftp', 'sftp', 'file', 'files', 'cdn', 'static',
			'blog', 'news', 'forum', 'forums', 'community',
			'shop', 'store', 'cart', 'checkout', 'payment',
			'dashboard', 'panel', 'control', 'cpanel', 'whm',
			'db', 'database', 'mysql', 'postgres', 'mongo',
			'backup', 'backups', 'old', 'archive', 'archives',
			'docs', 'documentation', 'wiki', 'help', 'support',
			'beta', 'alpha', 'demo', 'sandbox', 'playground',
			'mobile', 'm', 'app', 'apps', 'application',
			'vpn', 'remote', 'ssh', 'rdp', 'gateway'
		]
	
	def analyze_comprehensive(self, url: str) -> Dict[str, Any]:
		"""
		Análisis completo de una URL con todas las técnicas
		
		Args:
			url: URL a analizar
			
		Returns:
			Dict con todos los hallazgos
		"""
		results = {
			'url': url,
			'subdomains': [],
			'api_endpoints': [],
			'backup_files': [],
			'config_files': [],
			'source_code_exposed': [],
			'error_pages': [],
			'robots_txt': {},
			'sitemap_info': {},
			'js_endpoints': [],
			'technology_versions': {},
			'useful_paths': [],
			'recommendations': []
		}
		
		try:
			parsed = urlparse(url)
			base_domain = parsed.netloc
			scheme = parsed.scheme or 'https'
			
			# 1. Subdomain enumeration
			print(f"[*] Enumerando subdominios de {base_domain}...")
			results['subdomains'] = self._enumerate_subdomains(base_domain, scheme)
			
			# 2. Robots.txt analysis
			print(f"[*] Analizando robots.txt...")
			results['robots_txt'] = self._analyze_robots_txt(url)
			
			# 3. Sitemap analysis
			print(f"[*] Analizando sitemaps...")
			results['sitemap_info'] = self._analyze_sitemaps(url)
			
			# 4. Obtener página principal para análisis
			response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
			
			if response.status_code == 200:
				# 5. Technology fingerprinting (versiones exactas)
				print(f"[*] Detectando versiones exactas...")
				results['technology_versions'] = self._fingerprint_versions(response)
				
				# 6. API discovery
				print(f"[*] Descubriendo endpoints de API...")
				results['api_endpoints'] = self._discover_api_endpoints(url, response.text)
				
				# 7. JavaScript analysis
				print(f"[*] Analizando JavaScript...")
				results['js_endpoints'] = self._analyze_javascript(url, response.text)
				
				# 8. Backup files detection
				print(f"[*] Buscando archivos de backup...")
				results['backup_files'] = self._find_backup_files(url, response.text)
				
				# 9. Configuration files detection
				print(f"[*] Buscando archivos de configuración...")
				results['config_files'] = self._find_config_files(url, response.text)
				
				# 10. Source code exposure
				print(f"[*] Buscando código fuente expuesto...")
				results['source_code_exposed'] = self._find_source_code(url, response.text)
				
				# 11. Error pages analysis
				print(f"[*] Analizando páginas de error...")
				results['error_pages'] = self._analyze_error_pages(url)
			
			# 12. Generar recomendaciones
			results['recommendations'] = self._generate_hacker_recommendations(results)
			
		except Exception as e:
			results['error'] = str(e)
		
		return results
	
	def _enumerate_subdomains(self, domain: str, scheme: str = 'https') -> List[Dict[str, Any]]:
		"""Enumera subdominios comunes"""
		found_subdomains = []
		
		for subdomain in self.common_subdomains[:50]:  # Limitar a 50 para velocidad
			test_url = f"{scheme}://{subdomain}.{domain}"
			try:
				response = self.session.get(test_url, timeout=3, allow_redirects=False)
				if response.status_code in [200, 301, 302, 403, 401]:
					found_subdomains.append({
						'subdomain': f"{subdomain}.{domain}",
						'url': test_url,
						'status': response.status_code,
						'server': response.headers.get('Server', 'Unknown')
					})
			except:
				continue
			time.sleep(0.1)  # Pausa para no saturar
		
		return found_subdomains
	
	def _analyze_robots_txt(self, base_url: str) -> Dict[str, Any]:
		"""Analiza robots.txt para paths ocultos"""
		robots_url = urljoin(base_url, '/robots.txt')
		info = {
			'exists': False,
			'disallowed_paths': [],
			'sitemap_urls': [],
			'user_agents': [],
			'useful_paths': []
		}
		
		try:
			response = self.session.get(robots_url, timeout=self.timeout)
			if response.status_code == 200:
				info['exists'] = True
				content = response.text
				
				# Parsear robots.txt
				current_ua = None
				for line in content.split('\n'):
					line = line.strip()
					if not line or line.startswith('#'):
						continue
					
					if ':' in line:
						key, value = line.split(':', 1)
						key = key.strip().lower()
						value = value.strip()
						
						if key == 'user-agent':
							current_ua = value
							if value not in info['user_agents']:
								info['user_agents'].append(value)
						
						elif key == 'disallow':
							if value and value != '/':
								path = urljoin(base_url, value)
								info['disallowed_paths'].append(path)
								info['useful_paths'].append({
									'path': value,
									'type': 'disallowed',
									'note': 'Oculto en robots.txt - puede ser sensible'
								})
						
						elif key == 'allow':
							if value:
								info['useful_paths'].append({
									'path': value,
									'type': 'allowed',
									'note': 'Explícitamente permitido'
								})
						
						elif key == 'sitemap':
							info['sitemap_urls'].append(value)
		
		except Exception:
			pass
		
		return info
	
	def _analyze_sitemaps(self, base_url: str) -> Dict[str, Any]:
		"""Analiza sitemaps para estructura del sitio"""
		info = {
			'sitemaps_found': [],
			'urls_discovered': [],
			'structure': {}
		}
		
		# URLs comunes de sitemap
		sitemap_urls = [
			'/sitemap.xml',
			'/sitemap_index.xml',
			'/sitemap1.xml',
			'/sitemap.txt',
			'/sitemap.html',
			'/sitemap_index.xml.gz'
		]
		
		for sitemap_path in sitemap_urls:
			sitemap_url = urljoin(base_url, sitemap_path)
			try:
				response = self.session.get(sitemap_url, timeout=self.timeout)
				if response.status_code == 200:
					info['sitemaps_found'].append(sitemap_url)
					
					# Parsear sitemap XML
					if 'xml' in sitemap_path:
						urls = self._parse_sitemap_xml(response.text)
						info['urls_discovered'].extend(urls)
					
					# Parsear sitemap TXT
					elif 'txt' in sitemap_path:
						urls = response.text.strip().split('\n')
						info['urls_discovered'].extend([u.strip() for u in urls if u.strip()])
			except Exception:
				pass
		
		# Analizar estructura de paths
		if info['urls_discovered']:
			paths = {}
			for url in info['urls_discovered'][:100]:  # Limitar a 100
				parsed = urlparse(url)
				path_parts = [p for p in parsed.path.split('/') if p]
				if path_parts:
					first_level = '/' + path_parts[0]
					if first_level not in paths:
						paths[first_level] = 0
					paths[first_level] += 1
			info['structure'] = paths
		
		return info
	
	def _parse_sitemap_xml(self, xml_content: str) -> List[str]:
		"""Parsea sitemap XML"""
		urls = []
		
		# Buscar URLs en el XML
		url_pattern = r'<loc>(.*?)</loc>'
		matches = re.findall(url_pattern, xml_content, re.IGNORECASE)
		urls.extend(matches)
		
		# También buscar sitemapindex
		sitemap_pattern = r'<sitemap><loc>(.*?)</loc></sitemap>'
		sitemap_matches = re.findall(sitemap_pattern, xml_content, re.IGNORECASE)
		for sitemap_url in sitemap_matches:
			try:
				response = self.session.get(sitemap_url, timeout=5)
				if response.status_code == 200:
					urls.extend(self._parse_sitemap_xml(response.text))
			except:
				continue
		
		return urls
	
	def _fingerprint_versions(self, response: requests.Response) -> Dict[str, str]:
		"""Identifica versiones exactas de tecnologías"""
		versions = {}
		
		# Analizar headers
		server = response.headers.get('Server', '')
		if server:
			# Apache version
			apache_match = re.search(r'Apache/(\d+\.\d+\.\d+)', server)
			if apache_match:
				versions['apache'] = apache_match.group(1)
			
			# Nginx version
			nginx_match = re.search(r'nginx/(\d+\.\d+\.\d+)', server, re.IGNORECASE)
			if nginx_match:
				versions['nginx'] = nginx_match.group(1)
			
			# IIS version
			iis_match = re.search(r'Microsoft-IIS/(\d+\.\d+)', server)
			if iis_match:
				versions['iis'] = iis_match.group(1)
		
		# PHP version
		php_version = response.headers.get('X-Powered-By', '')
		php_match = re.search(r'PHP/(\d+\.\d+\.\d+)', php_version)
		if php_match:
			versions['php'] = php_match.group(1)
		
		# Analizar contenido HTML
		if 'text/html' in response.headers.get('Content-Type', ''):
			html = response.text
			
			# WordPress version
			wp_match = re.search(r'wp-includes/js/wp-embed\.min\.js\?ver=(\d+\.\d+\.\d+)', html)
			if wp_match:
				versions['wordpress'] = wp_match.group(1)
			
			# jQuery version
			jq_match = re.search(r'jquery[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
			if jq_match:
				versions['jquery'] = jq_match.group(1)
			
			# React version
			react_match = re.search(r'react[.-]?(\d+\.\d+\.\d+)', html, re.IGNORECASE)
			if react_match:
				versions['react'] = react_match.group(1)
			
			# Django version (en comentarios HTML)
			django_match = re.search(r'Django[^\d]*(\d+\.\d+\.\d+)', html)
			if django_match:
				versions['django'] = django_match.group(1)
		
		return versions
	
	def _discover_api_endpoints(self, base_url: str, html: str) -> List[Dict[str, Any]]:
		"""Descubre endpoints de API no documentados"""
		endpoints = []
		
		# Buscar en JavaScript
		js_patterns = [
			r'["\'](/api/[^"\']+)["\']',
			r'["\'](/v\d+/[^"\']+)["\']',
			r'["\'](/rest/[^"\']+)["\']',
			r'["\'](/graphql[^"\']*)["\']',
			r'apiUrl\s*[:=]\s*["\']([^"\']+)["\']',
			r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
			r'endpoint\s*[:=]\s*["\']([^"\']+)["\']'
		]
		
		for pattern in js_patterns:
			matches = re.findall(pattern, html, re.IGNORECASE)
			for match in matches:
				if match.startswith('/') or match.startswith('http'):
					endpoint_url = urljoin(base_url, match) if match.startswith('/') else match
					if endpoint_url not in [e.get('url') for e in endpoints]:
						endpoints.append({
							'url': endpoint_url,
							'source': 'javascript_pattern',
							'pattern': pattern
						})
		
		# Buscar en comentarios HTML
		comment_pattern = r'<!--.*?-->'
		comments = re.findall(comment_pattern, html, re.DOTALL)
		for comment in comments:
			api_matches = re.findall(r'/api/[a-z0-9/_-]+', comment, re.IGNORECASE)
			for match in api_matches:
				endpoint_url = urljoin(base_url, match)
				if endpoint_url not in [e.get('url') for e in endpoints]:
					endpoints.append({
						'url': endpoint_url,
						'source': 'html_comment'
					})
		
		# Probar endpoints comunes
		common_endpoints = [
			'/api', '/api/v1', '/api/v2', '/api/v3',
			'/rest', '/rest/api', '/graphql', '/graphiql',
			'/swagger', '/swagger.json', '/swagger.yaml',
			'/api-docs', '/docs', '/documentation',
			'/api/health', '/api/status', '/api/info'
		]
		
		for endpoint_path in common_endpoints:
			endpoint_url = urljoin(base_url, endpoint_path)
			try:
				response = self.session.get(endpoint_url, timeout=3, allow_redirects=False)
				if response.status_code in [200, 401, 403]:
					if endpoint_url not in [e.get('url') for e in endpoints]:
						endpoints.append({
							'url': endpoint_url,
							'source': 'common_endpoint',
							'status': response.status_code
						})
			except:
				continue
			time.sleep(0.1)
		
		return endpoints
	
	def _analyze_javascript(self, base_url: str, html: str) -> List[Dict[str, Any]]:
		"""Analiza JavaScript para extraer endpoints y URLs"""
		endpoints = []
		
		soup = BeautifulSoup(html, 'html.parser')
		
		# Buscar archivos JavaScript
		for script in soup.find_all('script', src=True):
			js_url = urljoin(base_url, script['src'])
			
			try:
				response = self.session.get(js_url, timeout=5)
				if response.status_code == 200:
					js_content = response.text
					
					# Buscar URLs y endpoints en JS
					url_patterns = [
						r'["\'](https?://[^"\']+)["\']',
						r'["\'](/[a-z0-9/_-]+)["\']',
						r'url\s*[:=]\s*["\']([^"\']+)["\']',
						r'endpoint\s*[:=]\s*["\']([^"\']+)["\']',
						r'apiUrl\s*[:=]\s*["\']([^"\']+)["\']',
						r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
						r'fetch\(["\']([^"\']+)["\']',
						r'axios\.(get|post|put|delete)\(["\']([^"\']+)["\']',
						r'\.ajax\([^,]*["\']([^"\']+)["\']'
					]
					
					for pattern in url_patterns:
						matches = re.findall(pattern, js_content, re.IGNORECASE)
						for match in matches:
							if isinstance(match, tuple):
								match = match[-1]  # Tomar el último grupo
							
							if match.startswith('/') or match.startswith('http'):
								endpoint_url = urljoin(base_url, match) if match.startswith('/') else match
								if endpoint_url not in [e.get('url') for e in endpoints]:
									endpoints.append({
										'url': endpoint_url,
										'source_file': js_url,
										'pattern': pattern
									})
			except:
				continue
		
		# También buscar en JavaScript inline
		for script in soup.find_all('script'):
			if script.string:
				js_content = script.string
				url_matches = re.findall(r'["\'](/[a-z0-9/_-]+)["\']', js_content, re.IGNORECASE)
				for match in url_matches:
					if '/api' in match or '/v' in match or '/rest' in match:
						endpoint_url = urljoin(base_url, match)
						if endpoint_url not in [e.get('url') for e in endpoints]:
							endpoints.append({
								'url': endpoint_url,
								'source': 'inline_js'
							})
		
		return endpoints
	
	def _find_backup_files(self, base_url: str, html: str) -> List[Dict[str, Any]]:
		"""Busca archivos de backup"""
		backup_files = []
		
		# Buscar referencias a archivos de backup en HTML
		for pattern in self.backup_patterns:
			matches = re.findall(pattern, html, re.IGNORECASE)
			for match in matches:
				if match:
					backup_url = urljoin(base_url, match)
					backup_files.append({
						'url': backup_url,
						'pattern': pattern,
						'type': 'backup'
					})
		
		# Probar archivos de backup comunes
		common_backups = [
			'index.php.bak', 'index.php.old', 'index.php.backup',
			'config.php.bak', 'config.php.old',
			'.env.bak', '.env.old', '.env.backup',
			'database.sql.bak', 'database.sql.old',
			'backup.zip', 'backup.tar.gz', 'backup.tar'
		]
		
		for backup_name in common_backups:
			backup_url = urljoin(base_url, backup_name)
			try:
				response = self.session.get(backup_url, timeout=3, allow_redirects=False)
				if response.status_code == 200:
					backup_files.append({
						'url': backup_url,
						'status': 200,
						'size': len(response.content),
						'type': 'backup_found'
					})
			except:
				continue
			time.sleep(0.1)
		
		return backup_files
	
	def _find_config_files(self, base_url: str, html: str) -> List[Dict[str, Any]]:
		"""Busca archivos de configuración expuestos"""
		config_files = []
		
		# Buscar referencias en HTML
		for config_file in self.config_files:
			if config_file in html.lower():
				config_url = urljoin(base_url, config_file)
				config_files.append({
					'url': config_url,
					'file': config_file,
					'source': 'html_reference'
				})
		
		# Probar acceso directo a archivos de configuración
		for config_file in self.config_files[:20]:  # Limitar para velocidad
			config_url = urljoin(base_url, config_file)
			try:
				response = self.session.get(config_url, timeout=3, allow_redirects=False)
				if response.status_code == 200:
					# Verificar si parece un archivo de configuración
					content_type = response.headers.get('Content-Type', '')
					if 'text' in content_type or 'json' in content_type or 'xml' in content_type:
						config_files.append({
							'url': config_url,
							'file': config_file,
							'status': 200,
							'accessible': True,
							'content_preview': response.text[:200]
						})
			except:
				continue
			time.sleep(0.1)
		
		return config_files
	
	def _find_source_code(self, base_url: str, html: str) -> List[Dict[str, Any]]:
		"""Busca código fuente expuesto"""
		source_exposed = []
		
		# Buscar patrones de código fuente
		for pattern in self.source_code_patterns:
			matches = re.findall(pattern, html, re.IGNORECASE)
			for match in matches:
				if match:
					source_url = urljoin(base_url, match)
					source_exposed.append({
						'url': source_url,
						'type': 'source_code',
						'pattern': pattern
					})
		
		# Probar acceso a .git
		git_urls = [
			'/.git/config',
			'/.git/HEAD',
			'/.git/index',
			'/.git/logs/HEAD',
			'/.git/refs/heads/master'
		]
		
		for git_path in git_urls:
			git_url = urljoin(base_url, git_path)
			try:
				response = self.session.get(git_url, timeout=3, allow_redirects=False)
				if response.status_code == 200:
					source_exposed.append({
						'url': git_url,
						'type': 'git_repository',
						'accessible': True
					})
			except:
				continue
			time.sleep(0.1)
		
		# Buscar archivos de código fuente
		source_files = [
			'/package.json', '/composer.json', '/requirements.txt',
			'/pom.xml', '/build.gradle', '/Cargo.toml',
			'/.gitignore', '/.gitattributes'
		]
		
		for source_file in source_files:
			source_url = urljoin(base_url, source_file)
			try:
				response = self.session.get(source_url, timeout=3)
				if response.status_code == 200:
					source_exposed.append({
						'url': source_url,
						'type': 'source_file',
						'file': source_file,
						'accessible': True
					})
			except:
				continue
			time.sleep(0.1)
		
		return source_exposed
	
	def _analyze_error_pages(self, base_url: str) -> List[Dict[str, Any]]:
		"""Analiza páginas de error para información"""
		error_info = []
		
		# Probar paths que generan errores
		error_paths = [
			'/nonexistent-page-12345',
			'/test',
			'/admin',
			'/api/invalid',
			'/../../etc/passwd',
			'/?test=1'
		]
		
		for error_path in error_paths:
			error_url = urljoin(base_url, error_path)
			try:
				response = self.session.get(error_url, timeout=3, allow_redirects=False)
				
				# Analizar errores 404, 500, etc.
				if response.status_code >= 400:
					error_content = response.text.lower()
					
					# Buscar información útil en errores
					info_found = []
					
					if 'stack trace' in error_content or 'traceback' in error_content:
						info_found.append('Stack trace expuesto')
					
					if 'file' in error_content and 'not found' in error_content:
						# Extraer path del archivo
						file_match = re.search(r'file[^:]*:\s*([^\s\n]+)', error_content)
						if file_match:
							info_found.append(f"Path de archivo: {file_match.group(1)}")
					
					if 'database' in error_content or 'sql' in error_content:
						info_found.append('Información de base de datos')
					
					if 'version' in error_content:
						version_match = re.search(r'version[^:]*:\s*([^\s\n]+)', error_content)
						if version_match:
							info_found.append(f"Versión: {version_match.group(1)}")
					
					if info_found:
						error_info.append({
							'url': error_url,
							'status': response.status_code,
							'information_disclosed': info_found,
							'content_preview': response.text[:300]
						})
			except:
				continue
			time.sleep(0.1)
		
		return error_info
	
	def _generate_hacker_recommendations(self, results: Dict[str, Any]) -> List[str]:
		"""Genera recomendaciones específicas para hackers"""
		recommendations = []
		
		# Recomendaciones basadas en subdominios
		if results.get('subdomains'):
			recommendations.append(f"Se encontraron {len(results['subdomains'])} subdominios - Analizar cada uno por separado")
			for sub in results['subdomains'][:5]:
				if sub.get('status') == 403:
					recommendations.append(f"Subdominio {sub['subdomain']} devuelve 403 - Intentar bypass")
		
		# Recomendaciones basadas en robots.txt
		if results.get('robots_txt', {}).get('disallowed_paths'):
			recommendations.append("robots.txt tiene paths bloqueados - Estos pueden ser sensibles")
			for path in results['robots_txt']['disallowed_paths'][:5]:
				recommendations.append(f"Probar acceso a: {path}")
		
		# Recomendaciones basadas en sitemap
		if results.get('sitemap_info', {}).get('urls_discovered'):
			recommendations.append(f"Sitemap reveló {len(results['sitemap_info']['urls_discovered'])} URLs - Analizar estructura")
		
		# Recomendaciones basadas en API endpoints
		if results.get('api_endpoints'):
			recommendations.append(f"Se encontraron {len(results['api_endpoints'])} endpoints de API - Probar autenticación y métodos HTTP")
		
		# Recomendaciones basadas en archivos de backup
		if results.get('backup_files'):
			recommendations.append(f"⚠️ CRÍTICO: Se encontraron {len(results['backup_files'])} archivos de backup - Pueden contener información sensible")
		
		# Recomendaciones basadas en archivos de configuración
		if results.get('config_files'):
			recommendations.append(f"⚠️ CRÍTICO: Se encontraron {len(results['config_files'])} archivos de configuración expuestos - Revisar inmediatamente")
		
		# Recomendaciones basadas en código fuente
		if results.get('source_code_exposed'):
			recommendations.append(f"⚠️ CRÍTICO: Código fuente expuesto - Puede revelar lógica de negocio y vulnerabilidades")
		
		# Recomendaciones basadas en versiones
		if results.get('technology_versions'):
			recommendations.append("Versiones detectadas - Buscar CVEs específicos para estas versiones")
			for tech, version in results['technology_versions'].items():
				recommendations.append(f"  • {tech} {version}: Buscar CVEs en CVE database")
		
		# Recomendaciones basadas en JavaScript
		if results.get('js_endpoints'):
			recommendations.append(f"JavaScript reveló {len(results['js_endpoints'])} endpoints - Revisar archivos JS para más endpoints")
		
		return recommendations

