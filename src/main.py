"""
Interfaz principal de SentinelCore
Permite elegir entre análisis SAST (carpeta) o DAST (URL)
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from pathlib import Path
import threading
import time
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin
import threading
import requests
from bs4 import BeautifulSoup

from .sast.engine import SASTEngine
from .dast.engine import DASTEngine
from .dast.crawler import WebCrawler

# Exportadores opcionales
try:
	from .export.excel import ExcelExporter
	EXCEL_AVAILABLE = True
except ImportError:
	EXCEL_AVAILABLE = False

try:
	from .export.json import JSONExporter
	JSON_AVAILABLE = True
except ImportError:
	JSON_AVAILABLE = False


class MainWindow:
	"""Ventana principal de SentinelCore"""
	
	def __init__(self):
		"""Inicializa la ventana principal"""
		self.root = tk.Tk()
		self.root.title(">>> SENTINELCORE - SECURITY ANALYSIS ENGINE <<<")
		self.root.geometry("1400x900")
		self.root.configure(bg='#0a0a0a')
		
		# Colores del tema tipo hacker/terminal
		self.colors = {
			'bg_dark': '#0a0a0a',      # Negro profundo
			'bg_medium': '#0d1117',     # Negro azulado oscuro
			'bg_light': '#161b22',      # Gris muy oscuro
			'accent': '#00ff41',        # Verde neón brillante
			'success': '#00ff00',       # Verde terminal
			'warning': '#ffff00',       # Amarillo terminal
			'critical': '#ff0000',      # Rojo terminal
			'text': '#00ff00',          # Verde terminal (texto principal)
			'text_secondary': '#00cc00', # Verde más oscuro
			'cyan': '#00ffff',          # Cyan terminal
			'orange': '#ff8800'         # Naranja terminal
		}
		
		self.security_score = 100
		
		self.current_findings: List[Dict[str, Any]] = []
		self.discovered_links: List[str] = []
		self.selected_folder: Optional[str] = None
		self.selected_url: Optional[str] = None
		self.progress_bar: Optional[ttk.Progressbar] = None
		self.progress_label: Optional[tk.Label] = None
		self.is_discovering = False
		
		# Diccionarios de vulnerabilidades disponibles
		self.sast_vulnerabilities = {
			'basic': {
				'Hardcoded Secrets': 'Detecta contraseñas, API keys y secretos hardcodeados. Problema: Credenciales en código fuente. Impacto: Acceso no autorizado, compromiso de cuentas.',
				'SQL Injection': 'Detecta vulnerabilidades de inyección SQL. Problema: Concatenación de strings en queries. Impacto: Acceso a base de datos, robo de información.',
				'Input Validation': 'Detecta falta de validación de inputs. Problema: Inputs sin sanitizar o validar. Impacto: Múltiples vulnerabilidades (XSS, injection, etc).',
				'Weak Passwords': 'Detecta validación débil de contraseñas. Problema: Sin requisitos de complejidad. Impacto: Contraseñas fáciles de adivinar.',
				'Error Handling': 'Detecta manejo de errores inseguro. Problema: Errores exponen información sensible. Impacto: Information disclosure.'
			},
			'intermediate': {
				'XSS': 'Cross-Site Scripting - Detecta XSS reflejado y almacenado. Problema: Inputs reflejados sin encoding. Impacto: Robo de sesiones, ejecución de código.',
				'SSRF': 'Server-Side Request Forgery - Detecta requests no autorizados. Problema: URLs controladas por usuario. Impacto: Acceso a recursos internos.',
				'Path Traversal': 'Detecta acceso a archivos fuera del directorio. Problema: Rutas sin validar. Impacto: Lectura de archivos del sistema (LFI/RFI).',
				'Command Injection': 'Detecta ejecución de comandos insegura. Problema: Inputs en comandos del sistema. Impacto: Ejecución remota de código (RCE).',
				'XXE': 'XML External Entity - Detecta vulnerabilidades XXE. Problema: Parsing XML inseguro. Impacto: Lectura de archivos, SSRF, DoS.',
				'CSRF': 'Cross-Site Request Forgery - Detecta falta de tokens CSRF. Problema: Formularios sin protección. Impacto: Acciones no autorizadas.',
				'Data Flow': 'Análisis de flujo de datos. Problema: Datos no confiables llegan a funciones peligrosas. Impacto: Múltiples vulnerabilidades.',
				'Dependencies': 'Detecta dependencias vulnerables. Problema: Librerías con CVEs conocidos. Impacto: Explotación de vulnerabilidades conocidas.',
				'Insecure Random': 'Detecta uso de random no criptográfico. Problema: random() en lugar de secrets. Impacto: Valores predecibles, tokens débiles.',
				'Weak Hashing': 'Detecta algoritmos de hash débiles. Problema: MD5, SHA1 para seguridad. Impacto: Colisiones, bypass de validación.'
			},
			'advanced': {
				'Race Conditions': 'Detecta condiciones de carrera. Problema: Operaciones concurrentes sin sincronización. Impacto: Corrupción de datos, bypass de límites.',
				'Weak Cryptography': 'Detecta criptografía débil (MD5, SHA1, etc). Problema: Algoritmos obsoletos o mal implementados. Impacto: Descifrado, bypass de seguridad.',
				'Session Management': 'Detecta problemas de gestión de sesiones. Problema: Tokens predecibles, sin expiración. Impacto: Hijacking de sesiones.',
				'LDAP Injection': 'Detecta inyección LDAP. Problema: Inputs en queries LDAP sin sanitizar. Impacto: Bypass de autenticación, acceso a directorio.',
				'XPath Injection': 'Detecta inyección XPath. Problema: Inputs en queries XPath. Impacto: Acceso a datos XML no autorizado.',
				'Template Injection': 'Server-Side Template Injection (SSTI). Problema: Templates con input del usuario. Impacto: Ejecución de código remoto.',
				'Open Redirect': 'Detecta redirecciones abiertas. Problema: URLs de redirect sin validar. Impacto: Phishing, bypass de protección.',
				'Mass Assignment': 'Detecta asignación masiva sin protección. Problema: Objetos creados con todos los parámetros. Impacto: Escalación de privilegios.',
				'Insecure Deserialization': 'Detecta deserialización insegura. Problema: Deserialización de datos no confiables. Impacto: Ejecución de código, RCE.',
				'File Upload': 'Detecta problemas en subida de archivos. Problema: Sin validación de tipo/contenido. Impacto: Ejecución de código, almacenamiento malicioso.',
				'Sensitive Logging': 'Detecta logging de información sensible. Problema: Passwords, tokens en logs. Impacto: Exposición de credenciales.',
				'Business Logic': 'Detecta vulnerabilidades de lógica de negocio. Problema: Flujos de negocio incorrectos. Impacto: Bypass de validaciones, fraude.',
				'Complex Vulnerabilities': 'Vulnerabilidades complejas. Problema: Combinación de múltiples problemas. Impacto: Ataques avanzados, compromiso total.',
				'Time-based Attacks': 'Detecta vulnerabilidades de timing. Problema: Operaciones con tiempos diferentes. Impacto: Enumeración, bypass de autenticación.',
				'Memory Issues': 'Detecta problemas de memoria. Problema: Buffer overflows, use-after-free. Impacto: Corrupción de memoria, RCE.'
			}
		}
		
		self.dast_vulnerabilities = {
			'basic': {
				'Security Headers': 'Analiza headers de seguridad faltantes',
				'Information Disclosure': 'Detecta exposición de información sensible'
			},
			'intermediate': {
				'SQL Injection': 'Pruebas de inyección SQL',
				'XSS': 'Pruebas de Cross-Site Scripting',
				'SSRF': 'Pruebas de Server-Side Request Forgery',
				'Path Traversal': 'Pruebas de directory traversal',
				'CSRF': 'Verifica protección CSRF',
				'IDOR': 'Insecure Direct Object References',
				'JWT': 'Vulnerabilidades en tokens JWT',
				'CORS': 'Configuraciones CORS inseguras',
				'REST API': 'Análisis de APIs REST',
				'Rate Limiting': 'Verifica rate limiting'
			},
			'advanced': {
				'Fuzzing': 'Fuzzing avanzado de parámetros',
				'Authorization': 'Pruebas de autorización',
				'Timing Attacks': 'Ataques de timing',
				'Clickjacking': 'Falta de protección X-Frame-Options',
				'NoSQL Injection': 'Inyección NoSQL',
				'Weak Cryptography': 'Protocolos y cifrados débiles'
			}
		}
		
		self.selected_vulnerabilities: Dict[str, bool] = {}
		self.current_section = 'main'  # 'main', 'sast', 'dast'
		
		# Contenedor principal para navegación
		self.main_container = tk.Frame(self.root, bg=self.colors['bg_dark'])
		self.main_container.pack(fill=tk.BOTH, expand=True)
		
		self._show_main_menu()
	
	def _show_main_menu(self):
		"""Muestra el menú principal"""
		self.current_section = 'main'
		
		# Limpiar contenedor
		for widget in self.main_container.winfo_children():
			widget.destroy()
		
		# Header
		header = tk.Frame(self.main_container, bg=self.colors['bg_dark'], height=120)
		header.pack(fill=tk.X)
		header.pack_propagate(False)
		
		border_top = tk.Frame(header, bg=self.colors['accent'], height=3)
		border_top.pack(fill=tk.X)
		
		title_frame = tk.Frame(header, bg=self.colors['bg_dark'])
		title_frame.pack(expand=True, fill=tk.BOTH)
		
		title = tk.Label(
			title_frame,
			text=">>> SENTINELCORE <<<",
			font=('Consolas', 32, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent']
		)
		title.pack(pady=10)
		
		subtitle = tk.Label(
			title_frame,
			text="[SECURITY ANALYSIS ENGINE]",
			font=('Consolas', 14),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		subtitle.pack()
		
		border_bottom = tk.Frame(header, bg=self.colors['accent'], height=3)
		border_bottom.pack(fill=tk.X, side=tk.BOTTOM)
		
		# Contenedor de opciones
		options_frame = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		options_frame.pack(expand=True, fill=tk.BOTH, padx=100, pady=50)
		
		# Título de selección
		select_title = tk.Label(
			options_frame,
			text="[SELECT ANALYSIS TYPE]",
			font=('Consolas', 16, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			pady=30
		)
		select_title.pack()
		
		# Frame para botones
		buttons_frame = tk.Frame(options_frame, bg=self.colors['bg_dark'])
		buttons_frame.pack(expand=True)
		
		# Botón SAST
		sast_btn = tk.Button(
			buttons_frame,
			text="[SAST]\n>>> STATIC CODE ANALYSIS <<<\n\nAnalyze source code files\nDetect vulnerabilities in code\nSupport: Python, JS, Java, C/C++, Go, PHP, Ruby, C#",
			font=('Consolas', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=2,
			padx=40,
			pady=30,
			cursor='hand2',
			command=self._show_sast_section,
			highlightbackground=self.colors['accent'],
			highlightthickness=2,
			width=50,
			height=8
		)
		sast_btn.pack(side=tk.LEFT, padx=30, pady=20)
		
		# Botón DAST
		dast_btn = tk.Button(
			buttons_frame,
			text="[DAST]\n>>> DYNAMIC WEB ANALYSIS <<<\n\nAnalyze running web applications\nTest for vulnerabilities\nBypass 403, test APIs, scan endpoints",
			font=('Consolas', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['cyan'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['cyan'],
			relief=tk.SOLID,
			bd=2,
			padx=40,
			pady=30,
			cursor='hand2',
			command=self._show_dast_section,
			highlightbackground=self.colors['cyan'],
			highlightthickness=2,
			width=50,
			height=8
		)
		dast_btn.pack(side=tk.LEFT, padx=30, pady=20)
		
		# Footer
		footer = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		footer.pack(fill=tk.X, side=tk.BOTTOM, pady=20)
		
		info_text = tk.Label(
			footer,
			text=">>> Detects 50+ vulnerability types | OWASP Top 10 Coverage | Multi-language Support <<<",
			font=('Consolas', 10),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		info_text.pack()
	
	def _show_back_button(self, parent_frame):
		"""Muestra botón de retroceso al menú principal"""
		back_frame = tk.Frame(parent_frame, bg=self.colors['bg_dark'])
		back_frame.pack(fill=tk.X, padx=10, pady=10)
		
		back_btn = tk.Button(
			back_frame,
			text="← BACK TO MENU",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			padx=20,
			pady=10,
			cursor='hand2',
			command=self._show_main_menu,
			highlightbackground=self.colors['accent'],
			highlightthickness=1
		)
		back_btn.pack(side=tk.LEFT)
	
	def _show_sast_section(self):
		"""Muestra la sección de análisis SAST"""
		self.current_section = 'sast'
		
		# Limpiar contenedor
		for widget in self.main_container.winfo_children():
			widget.destroy()
		
		# Botón de retroceso
		self._show_back_button(self.main_container)
		
		# Llamar a _create_ui pero adaptado para SAST
		self._create_ui_sast()
	
	def _show_dast_section(self):
		"""Muestra la sección de análisis DAST"""
		self.current_section = 'dast'
		
		# Limpiar contenedor
		for widget in self.main_container.winfo_children():
			widget.destroy()
		
		# Botón de retroceso
		self._show_back_button(self.main_container)
		
		# Llamar a _create_ui pero adaptado para DAST
		self._create_ui_dast()
	
	def _create_ui_sast(self):
		"""Crea la interfaz para SAST"""
		self._create_ui_base('sast')
	
	def _create_ui_dast(self):
		"""Crea la interfaz para DAST"""
		self._create_ui_base('dast')
	
	def _create_ui_base(self, mode: str):
		"""Crea la interfaz base (compartida entre SAST y DAST)"""
		# Header estilo hacker/terminal
		header = tk.Frame(self.main_container, bg=self.colors['bg_dark'], height=100, relief=tk.FLAT, bd=1)
		header.pack(fill=tk.X, padx=0, pady=0)
		header.pack_propagate(False)
		
		# Borde superior tipo terminal
		header_color = self.colors['accent'] if mode == 'sast' else self.colors['cyan']
		border_top = tk.Frame(header, bg=header_color, height=2)
		border_top.pack(fill=tk.X)
		
		# Título principal estilo hacker
		title_frame = tk.Frame(header, bg=self.colors['bg_dark'])
		title_frame.pack(side=tk.LEFT, padx=20, pady=10)
		
		title_text = "[SAST] STATIC CODE ANALYSIS" if mode == 'sast' else "[DAST] DYNAMIC WEB ANALYSIS"
		title = tk.Label(
			title_frame,
			text=title_text,
			font=('Consolas', 18, 'bold'),
			bg=self.colors['bg_dark'],
			fg=header_color,
			cursor='hand2'
		)
		title.pack()
		
		subtitle_text = "Analyze source code for vulnerabilities" if mode == 'sast' else "Test running applications for vulnerabilities"
		subtitle = tk.Label(
			title_frame,
			text=subtitle_text,
			font=('Consolas', 9),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		subtitle.pack()
		
		# Score panel estilo terminal
		score_frame = tk.Frame(header, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
		score_frame.pack(side=tk.RIGHT, padx=20, pady=10)
		
		# Borde verde tipo terminal
		score_border = tk.Frame(score_frame, bg=header_color, height=1)
		score_border.pack(fill=tk.X)
		
		tk.Label(
			score_frame,
			text="[SECURITY_SCORE]",
			font=('Consolas', 8, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary']
		).pack(padx=10, pady=3)
		
		self.score_label = tk.Label(
			score_frame,
			text="100",
			font=('Consolas', 28, 'bold'),
			bg=self.colors['bg_medium'],
			fg=header_color
		)
		self.score_label.pack(padx=10, pady=5)
		
		# Panel principal con mejor distribución
		content_container = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		content_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Panel izquierdo: Configuración y entrada
		left_panel = tk.Frame(content_container, bg=self.colors['bg_dark'], width=500)
		left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=False, padx=(0, 10))
		left_panel.pack_propagate(False)
		
		# Guardar referencia para uso posterior
		self.content_container = content_container
		
		# NO mostrar botones de selección de tipo - ya estamos en el modo correcto
		# Configurar directamente según el modo
		self.current_mode = mode
		
		# Frame contenedor con scroll para el panel de entrada
		input_container = tk.Frame(left_panel, bg=self.colors['bg_dark'])
		input_container.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
		
		# Scrollbar para el contenedor
		input_scrollbar = tk.Scrollbar(input_container, orient=tk.VERTICAL)
		input_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Canvas para scroll
		input_canvas = tk.Canvas(
			input_container,
			bg=self.colors['bg_dark'],
			yscrollcommand=input_scrollbar.set,
			relief=tk.FLAT,
			bd=0,
			highlightthickness=0
		)
		input_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		input_scrollbar.config(command=input_canvas.yview)
		
		# Frame interno para el contenido
		self.input_frame = tk.Frame(
			input_canvas,
			bg=self.colors['bg_dark'],
			relief=tk.SOLID,
			bd=1
		)
		input_canvas_window = input_canvas.create_window((0, 0), window=self.input_frame, anchor='nw')
		
		# Configurar scroll del canvas
		def configure_input_scroll(event):
			input_canvas.configure(scrollregion=input_canvas.bbox('all'))
			input_canvas.itemconfig(input_canvas_window, width=event.width)
		
		self.input_frame.bind('<Configure>', configure_input_scroll)
		input_canvas.bind('<Configure>', lambda e: input_canvas.itemconfig(input_canvas_window, width=e.width))
		
		# Habilitar scroll con rueda del mouse
		def on_mousewheel(event):
			input_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
		
		input_canvas.bind_all("<MouseWheel>", on_mousewheel)
		
		# Guardar referencia al canvas
		self.input_canvas = input_canvas
		self.input_canvas_window = input_canvas_window
		
		# Configurar directamente según el modo (después de crear el input_frame)
		if mode == 'sast':
			self._select_folder_mode()
		else:
			self._select_url_mode()
		
		# Panel derecho: Resultados (siempre visible)
		right_panel = tk.Frame(content_container, bg=self.colors['bg_dark'])
		right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
		
		# Panel de resultados estilo hacker/terminal
		self.results_frame = tk.Frame(
			right_panel,
			bg=self.colors['bg_dark'],
			relief=tk.SOLID,
			bd=1
		)
		self.results_frame.pack(fill=tk.BOTH, expand=True)
		
		# Título estilo terminal
		results_title_frame = tk.Frame(self.results_frame, bg=self.colors['bg_dark'])
		results_title_frame.pack(fill=tk.X, padx=10, pady=10)
		
		results_title = tk.Label(
			results_title_frame,
			text="[ANALYSIS RESULTS]",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			anchor='w'
		)
		results_title.pack(anchor='w')
		
		# Borde verde
		results_border = tk.Frame(self.results_frame, bg=self.colors['accent'], height=1)
		results_border.pack(fill=tk.X, padx=10)
		
		# Mensaje inicial en el panel de resultados estilo terminal
		mode_text = "SAST" if mode == 'sast' else "DAST"
		initial_message = tk.Label(
			self.results_frame,
			f">>> {mode_text} MODE SELECTED\n>>> CONFIGURE OPTIONS AND START ANALYSIS\n>>> RESULTS WILL APPEAR HERE",
			font=('Consolas', 10),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary'],
			justify=tk.LEFT,
			anchor='nw'
		)
		initial_message.pack(expand=True, fill=tk.BOTH, padx=20, pady=20)
		self.results_initial_message = initial_message
		
		# Status bar estilo terminal
		status_container = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		status_container.pack(side=tk.BOTTOM, fill=tk.X)
		
		# Borde superior del status bar
		status_border = tk.Frame(status_container, bg=self.colors['accent'], height=1)
		status_border.pack(fill=tk.X)
		
		mode_status = f"{mode.upper()} MODE" if mode else "READY"
		self.status_bar = tk.Label(
			status_container,
			f">>> {mode_status} - CONFIGURE AND ANALYZE",
			font=('Consolas', 9),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			anchor=tk.W,
			padx=10,
			pady=5
		)
		self.status_bar.pack(side=tk.LEFT, fill=tk.X, expand=True)
		
		# Indicador de estado estilo terminal
		self.status_indicator = tk.Label(
			status_container,
			text="[ONLINE]",
			font=('Consolas', 8, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			padx=10,
			pady=5
		)
		self.status_indicator.pack(side=tk.RIGHT)
		
		# Inicializar modo según la sección actual
		if not hasattr(self, 'current_mode'):
			self.current_mode = None
	
	def _select_folder_mode(self):
		"""Activa el modo de análisis de carpeta (SAST)"""
		self.current_mode = 'sast'
		self._clear_input_frame()
		
		# Título estilo terminal
		title_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		title_frame.pack(fill=tk.X, padx=10, pady=10)
		
		label = tk.Label(
			title_frame,
			text="[SELECT FOLDER TO ANALYZE]",
			font=('Consolas', 11, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent']
		)
		label.pack(anchor='w')
		
		# Borde verde
		border = tk.Frame(self.input_frame, bg=self.colors['accent'], height=1)
		border.pack(fill=tk.X, padx=10)
		
		# Frame para entrada y botón estilo terminal
		entry_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		entry_frame.pack(fill=tk.X, padx=10, pady=10)
		
		# Prompt estilo terminal
		prompt_label = tk.Label(
			entry_frame,
			text=">>> ",
			font=('Consolas', 11, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent']
		)
		prompt_label.pack(side=tk.LEFT)
		
		self.folder_entry = tk.Entry(
			entry_frame,
			font=('Consolas', 10),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			insertbackground=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			highlightbackground=self.colors['accent'],
			highlightthickness=1
		)
		self.folder_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
		
		browse_btn = tk.Button(
			entry_frame,
			text="[BROWSE]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			padx=12,
			pady=5,
			cursor='hand2',
			command=self._browse_folder,
			highlightbackground=self.colors['accent'],
			highlightthickness=1
		)
		browse_btn.pack(side=tk.RIGHT)
		
		# Opciones de análisis estilo terminal
		options_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		options_frame.pack(fill=tk.X, padx=10, pady=10)
		
		tk.Label(
			options_frame,
			text="[ANALYSIS_LEVEL]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		).pack(side=tk.LEFT, padx=(0, 10))
		
		self.analysis_level = ttk.Combobox(
			options_frame,
			values=['basic', 'intermediate', 'advanced'],
			state='readonly',
			width=15,
			font=('Consolas', 9)
		)
		self.analysis_level.set('intermediate')
		self.analysis_level.pack(side=tk.LEFT, padx=(0, 20))
		self.analysis_level.bind('<<ComboboxSelected>>', lambda e: self._update_vulnerability_menu('sast'))
		
		# Estilo del combobox
		style = ttk.Style()
		style.theme_use('clam')
		style.configure('TCombobox', 
			fieldbackground=self.colors['bg_medium'],
			background=self.colors['bg_medium'],
			foreground=self.colors['accent'],
			borderwidth=1,
			relief=tk.SOLID
		)
		
		# Panel de selección de vulnerabilidades
		self._create_vulnerability_selection_menu('sast')
		
		# Frame para botón PLAY estilo hacker
		play_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		play_frame.pack(fill=tk.X, padx=10, pady=15)
		
		# Borde superior
		play_border_top = tk.Frame(play_frame, bg=self.colors['accent'], height=1)
		play_border_top.pack(fill=tk.X)
		
		# Botón PLAY estilo hacker/terminal
		play_btn = tk.Button(
			play_frame,
			text=">>> EXECUTE ANALYSIS <<<",
			font=('Consolas', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=2,
			padx=40,
			pady=15,
			cursor='hand2',
			command=self._start_sast_analysis,
			highlightbackground=self.colors['accent'],
			highlightthickness=2
		)
		play_btn.pack(pady=10)
		
		# Borde inferior
		play_border_bottom = tk.Frame(play_frame, bg=self.colors['accent'], height=1)
		play_border_bottom.pack(fill=tk.X)
		
		self._update_status("Modo SAST seleccionado - Selecciona vulnerabilidades y presiona PLAY")
	
	def _select_url_mode(self):
		"""Activa el modo de análisis de URL (DAST)"""
		if not hasattr(self, 'current_mode'):
			self.current_mode = 'dast'
		else:
			self.current_mode = 'dast'
		self._clear_input_frame()
		
		# Título estilo terminal
		title_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		title_frame.pack(fill=tk.X, padx=10, pady=10)
		
		label = tk.Label(
			title_frame,
			text="[ENTER URL TO ANALYZE]",
			font=('Consolas', 11, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['cyan']
		)
		label.pack(anchor='w')
		
		# Borde cyan
		border = tk.Frame(self.input_frame, bg=self.colors['cyan'], height=1)
		border.pack(fill=tk.X, padx=10)
		
		# Frame para entrada y botón
		entry_frame = tk.Frame(self.input_frame, bg=self.colors['bg_medium'])
		entry_frame.pack(fill=tk.X, pady=10)
		
		# Prompt estilo terminal
		prompt_label = tk.Label(
			entry_frame,
			text=">>> ",
			font=('Consolas', 11, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['cyan']
		)
		prompt_label.pack(side=tk.LEFT)
		
		self.url_entry = tk.Entry(
			entry_frame,
			font=('Consolas', 10),
			bg=self.colors['bg_medium'],
			fg=self.colors['cyan'],
			insertbackground=self.colors['cyan'],
			relief=tk.SOLID,
			bd=1,
			highlightbackground=self.colors['cyan'],
			highlightthickness=1
		)
		self.url_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
		self.url_entry.insert(0, "https://")
		self.url_entry.bind('<FocusIn>', self._on_url_focus_in)
		self.url_entry.bind('<FocusOut>', self._on_url_focus_out)
		
		discover_btn = tk.Button(
			entry_frame,
			text="[DISCOVER]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['cyan'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['cyan'],
			relief=tk.SOLID,
			bd=1,
			padx=12,
			pady=5,
			cursor='hand2',
			command=self._discover_links,
			state=tk.NORMAL,
			highlightbackground=self.colors['cyan'],
			highlightthickness=1
		)
		discover_btn.pack(side=tk.RIGHT)
		
		# Frame para barra de progreso (inicialmente oculta)
		self.progress_frame = tk.Frame(self.input_frame, bg=self.colors['bg_medium'])
		# No lo empaquetamos todavía, se mostrará cuando sea necesario
		self.progress_bar = None
		self.progress_label = None
		
		# Opciones de análisis
		options_frame = tk.Frame(self.input_frame, bg=self.colors['bg_medium'])
		options_frame.pack(fill=tk.X, pady=10)
		
		tk.Label(
			options_frame,
			text="Nivel de Análisis:",
			font=('Arial', 10),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary']
		).pack(side=tk.LEFT, padx=(0, 10))
		
		self.dast_level = ttk.Combobox(
			options_frame,
			values=['basic', 'intermediate', 'advanced'],
			state='readonly',
			width=15
		)
		self.dast_level.set('intermediate')
		self.dast_level.pack(side=tk.LEFT, padx=(0, 20))
		self.dast_level.bind('<<ComboboxSelected>>', lambda e: self._update_vulnerability_menu('dast'))
		
		# Panel de selección de vulnerabilidades
		self._create_vulnerability_selection_menu('dast')
		
		# Frame para botón PLAY estilo hacker
		play_frame = tk.Frame(self.input_frame, bg=self.colors['bg_dark'])
		play_frame.pack(fill=tk.X, padx=10, pady=15)
		
		# Borde superior
		play_border_top = tk.Frame(play_frame, bg=self.colors['cyan'], height=1)
		play_border_top.pack(fill=tk.X)
		
		# Botón PLAY estilo hacker/terminal
		play_btn = tk.Button(
			play_frame,
			text=">>> EXECUTE ANALYSIS <<<",
			font=('Consolas', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['cyan'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['cyan'],
			relief=tk.SOLID,
			bd=2,
			padx=40,
			pady=15,
			cursor='hand2',
			command=self._start_dast_analysis,
			highlightbackground=self.colors['cyan'],
			highlightthickness=2
		)
		play_btn.pack(pady=10)
		
		# Borde inferior
		play_border_bottom = tk.Frame(play_frame, bg=self.colors['cyan'], height=1)
		play_border_bottom.pack(fill=tk.X)
		
		self._update_status("Modo DAST seleccionado - Selecciona vulnerabilidades y presiona PLAY")
	
	def _clear_input_frame(self):
		"""Limpia el frame de entrada"""
		# Limpiar todos los widgets del frame interno
		for widget in self.input_frame.winfo_children():
			widget.destroy()
		self.selected_vulnerabilities = {}
		
		# Actualizar scroll del canvas
		if hasattr(self, 'input_canvas'):
			self.input_canvas.configure(scrollregion=self.input_canvas.bbox('all'))
	
	def _create_vulnerability_selection_menu(self, mode: str):
		"""Crea el menú de selección de vulnerabilidades"""
		# Frame para el menú de vulnerabilidades estilo hacker
		vuln_frame = tk.Frame(
			self.input_frame,
			bg=self.colors['bg_dark'],
			relief=tk.SOLID,
			bd=1
		)
		vuln_frame.pack(fill=tk.X, expand=False, padx=10, pady=10)
		
		# Título estilo terminal
		vuln_title = tk.Label(
			vuln_frame,
			text="[SELECT VULNERABILITIES TO ANALYZE]",
			font=('Consolas', 10, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			anchor='w'
		)
		vuln_title.pack(fill=tk.X, padx=10, pady=5)
		
		# Borde verde
		vuln_border = tk.Frame(vuln_frame, bg=self.colors['accent'], height=1)
		vuln_border.pack(fill=tk.X, padx=10)
		
		# Frame con scrollbar para las vulnerabilidades (altura limitada)
		scroll_container = tk.Frame(vuln_frame, bg=self.colors['bg_medium'], height=250)
		scroll_container.pack(fill=tk.BOTH, expand=False, padx=5, pady=5)
		scroll_container.pack_propagate(False)  # Mantener altura fija
		
		# Scrollbar
		scrollbar = tk.Scrollbar(scroll_container)
		scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Canvas para scroll
		canvas = tk.Canvas(
			scroll_container,
			bg=self.colors['bg_light'],
			yscrollcommand=scrollbar.set,
			relief=tk.FLAT,
			bd=0,
			highlightthickness=0
		)
		canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		scrollbar.config(command=canvas.yview)
		
		# Frame interno para checkboxes
		inner_frame = tk.Frame(canvas, bg=self.colors['bg_light'])
		canvas_window = canvas.create_window((0, 0), window=inner_frame, anchor='nw')
		
		# Obtener nivel seleccionado
		level = self.analysis_level.get() if mode == 'sast' else self.dast_level.get()
		
		# Obtener vulnerabilidades según modo y nivel
		vulns = {}
		if mode == 'sast':
			# Incluir todas las vulnerabilidades hasta el nivel seleccionado
			for lvl in ['basic', 'intermediate', 'advanced']:
				if lvl == 'basic' or (lvl == 'intermediate' and level in ['intermediate', 'advanced']) or (lvl == 'advanced' and level == 'advanced'):
					vulns.update(self.sast_vulnerabilities[lvl])
		else:
			for lvl in ['basic', 'intermediate', 'advanced']:
				if lvl == 'basic' or (lvl == 'intermediate' and level in ['intermediate', 'advanced']) or (lvl == 'advanced' and level == 'advanced'):
					vulns.update(self.dast_vulnerabilities[lvl])
		
		# Crear checkboxes
		self.vuln_checkboxes = {}
		row = 0
		for vuln_name, description in vulns.items():
			# Inicializar como seleccionado por defecto
			self.selected_vulnerabilities[vuln_name] = tk.BooleanVar(value=True)
			
			# Frame para cada vulnerabilidad estilo terminal
			vuln_item = tk.Frame(inner_frame, bg=self.colors['bg_medium'], relief=tk.FLAT, bd=0)
			vuln_item.pack(fill=tk.X, padx=5, pady=2)
			
			# Checkbox estilo terminal
			checkbox = tk.Checkbutton(
				vuln_item,
				text=f"[{vuln_name}]",
				variable=self.selected_vulnerabilities[vuln_name],
				font=('Consolas', 9, 'bold'),
				bg=self.colors['bg_medium'],
				fg=self.colors['accent'],
				selectcolor=self.colors['bg_dark'],
				activebackground=self.colors['bg_medium'],
				activeforeground=self.colors['accent'],
				relief=tk.FLAT
			)
			checkbox.pack(side=tk.LEFT, padx=5)
			
			# Descripción estilo terminal
			desc_label = tk.Label(
				vuln_item,
				text=f">>> {description}",
				font=('Consolas', 8),
				bg=self.colors['bg_medium'],
				fg=self.colors['text_secondary'],
				anchor='w'
			)
			desc_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
			
			self.vuln_checkboxes[vuln_name] = checkbox
			row += 1
		
		# Configurar scroll del canvas
		def configure_scroll(event):
			canvas.configure(scrollregion=canvas.bbox('all'))
			canvas.itemconfig(canvas_window, width=event.width)
		
		inner_frame.bind('<Configure>', configure_scroll)
		canvas.bind('<Configure>', lambda e: canvas.itemconfig(canvas_window, width=e.width))
		
		# Botones de selección rápida estilo terminal
		select_frame = tk.Frame(vuln_frame, bg=self.colors['bg_dark'])
		select_frame.pack(fill=tk.X, padx=10, pady=5)
		
		select_all_btn = tk.Button(
			select_frame,
			text="[SELECT_ALL]",
			font=('Consolas', 8, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			padx=8,
			pady=4,
			cursor='hand2',
			command=lambda: self._select_all_vulnerabilities(True),
			highlightbackground=self.colors['accent'],
			highlightthickness=1
		)
		select_all_btn.pack(side=tk.LEFT, padx=3)
		
		deselect_all_btn = tk.Button(
			select_frame,
			text="[DESELECT_ALL]",
			font=('Consolas', 8, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['critical'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['critical'],
			relief=tk.SOLID,
			bd=1,
			padx=8,
			pady=4,
			cursor='hand2',
			command=lambda: self._select_all_vulnerabilities(False),
			highlightbackground=self.colors['critical'],
			highlightthickness=1
		)
		deselect_all_btn.pack(side=tk.LEFT, padx=3)
		
		# Botón para ver documentación estilo terminal
		doc_btn = tk.Button(
			select_frame,
			text="[DOCS]",
			font=('Consolas', 8, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['warning'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['warning'],
			relief=tk.SOLID,
			bd=1,
			padx=8,
			pady=4,
			cursor='hand2',
			command=lambda: self._show_vulnerability_documentation(mode),
			highlightbackground=self.colors['warning'],
			highlightthickness=1
		)
		doc_btn.pack(side=tk.LEFT, padx=3)
		
		# Guardar referencia al canvas para actualizaciones
		self.vuln_canvas = canvas
		self.vuln_inner_frame = inner_frame
	
	def _update_vulnerability_menu(self, mode: str):
		"""Actualiza el menú de vulnerabilidades cuando cambia el nivel"""
		# Limpiar frame de vulnerabilidades para evitar duplicación
		if hasattr(self, 'vuln_selection_frame'):
			try:
				self.vuln_selection_frame.destroy()
			except:
				pass
		
		# Limpiar también los checkboxes
		self.selected_vulnerabilities = {}
		if hasattr(self, 'vuln_checkboxes'):
			self.vuln_checkboxes = {}
		
		# Recrear el menú
		self._create_vulnerability_selection_menu(mode)
	
	def _select_all_vulnerabilities(self, select: bool):
		"""Selecciona o deselecciona todas las vulnerabilidades"""
		for var in self.selected_vulnerabilities.values():
			if isinstance(var, tk.BooleanVar):
				var.set(select)
	
	def _show_vulnerability_documentation(self, mode: str):
		"""Muestra documentación de todas las vulnerabilidades"""
		# Crear ventana de documentación
		doc_window = tk.Toplevel(self.root)
		doc_window.title("📖 Documentación de Vulnerabilidades")
		doc_window.geometry("800x600")
		doc_window.configure(bg=self.colors['bg_dark'])
		
		# Header
		header = tk.Label(
			doc_window,
			text="📖 DOCUMENTACIÓN DE VULNERABILIDADES",
			font=('Arial', 16, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['success']
		)
		header.pack(pady=10)
		
		# Frame con scroll
		scroll_frame = tk.Frame(doc_window, bg=self.colors['bg_dark'])
		scroll_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		scrollbar = tk.Scrollbar(scroll_frame)
		scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		text_widget = scrolledtext.ScrolledText(
			scroll_frame,
			font=('Consolas', 10),
			bg=self.colors['bg_light'],
			fg=self.colors['text'],
			wrap=tk.WORD,
			yscrollcommand=scrollbar.set,
			relief=tk.FLAT,
			bd=0
		)
		text_widget.pack(fill=tk.BOTH, expand=True)
		scrollbar.config(command=text_widget.yview)
		
		# Obtener vulnerabilidades según modo
		all_vulns = {}
		if mode == 'sast':
			for level, vulns in self.sast_vulnerabilities.items():
				all_vulns.update(vulns)
		else:
			for level, vulns in self.dast_vulnerabilities.items():
				all_vulns.update(vulns)
		
		# Escribir documentación
		text_widget.insert(tk.END, "=" * 70 + "\n")
		text_widget.insert(tk.END, "DOCUMENTACIÓN COMPLETA DE VULNERABILIDADES\n")
		text_widget.insert(tk.END, "=" * 70 + "\n\n")
		
		for i, (vuln_name, description) in enumerate(all_vulns.items(), 1):
			text_widget.insert(tk.END, f"\n{i}. {vuln_name}\n")
			text_widget.insert(tk.END, f"   {description}\n")
			text_widget.insert(tk.END, "-" * 70 + "\n")
		
		text_widget.insert(tk.END, f"\n\nTotal de vulnerabilidades documentadas: {len(all_vulns)}\n")
		text_widget.config(state=tk.DISABLED)
		
		# Botón cerrar
		close_btn = tk.Button(
			doc_window,
			text="❌ CERRAR",
			font=('Arial', 10, 'bold'),
			bg=self.colors['accent'],
			fg='white',
			relief=tk.RAISED,
			bd=3,
			padx=20,
			pady=10,
			cursor='hand2',
			command=doc_window.destroy
		)
		close_btn.pack(pady=10)
	
	def _browse_folder(self):
		"""Abre el diálogo para seleccionar carpeta"""
		folder = filedialog.askdirectory(title="Selecciona la carpeta a analizar")
		if folder:
			self.folder_entry.delete(0, tk.END)
			self.folder_entry.insert(0, folder)
			self.selected_folder = folder
			self._update_status(f"Carpeta seleccionada: {folder}")
	
	def _discover_links(self):
		"""Descubre los enlaces de la URL ingresada"""
		url = self.url_entry.get().strip()
		
		if not url or url == "https://":
			messagebox.showwarning("Advertencia", "Por favor ingresa una URL válida")
			return
		
		if self.is_discovering:
			messagebox.showinfo("Información", "Ya se está descubriendo enlaces, por favor espera...")
			return
		
		# Validar URL
		try:
			parsed = urlparse(url)
			if not parsed.scheme:
				url = "https://" + url
				self.url_entry.delete(0, tk.END)
				self.url_entry.insert(0, url)
		except Exception:
			messagebox.showerror("Error", "URL inválida")
			return
		
		self.selected_url = url
		self.is_discovering = True
		self._show_progress_bar()
		self._update_status(f"🔍 Descubriendo enlaces de {url}...")
		
		# Ejecutar en thread separado
		thread = threading.Thread(target=self._discover_links_thread, args=(url,))
		thread.daemon = True
		thread.start()
	
	def _discover_links_thread(self, url: str):
		"""Thread para descubrir enlaces (optimizado y rápido)"""
		try:
			# Actualizar progreso
			self.root.after(0, lambda: self._update_progress(10, "Conectando con el servidor..."))
			
			# Usar crawler optimizado para descubrimiento rápido
			# Solo profundidad 1 para ser más rápido en el descubrimiento inicial
			self.root.after(0, lambda: self._update_progress(30, "Analizando página principal..."))
			
			# Obtener la página principal primero (método optimizado y rápido)
			
			session = requests.Session()
			session.headers.update({'User-Agent': 'SentinelCore/1.0'})
			
			response = session.get(url, timeout=5, allow_redirects=True)
			
			# Manejar diferentes códigos de estado
			if response.status_code == 200:
				# Detectar tecnologías y análisis avanzado
				self.root.after(0, lambda: self._update_progress(30, "Detectando tecnologías y análisis avanzado..."))
				tech_info = None
				try:
					from .dast.technology_detector import TechnologyDetector
					tech_detector = TechnologyDetector()
					tech_info = tech_detector.detect(url, use_advanced=True)
				except Exception as e:
					print(f"[DEBUG] Error en detección de tecnologías: {e}")
				
				self.root.after(0, lambda: self._update_progress(50, "Extrayendo enlaces de la página..."))
				
				# Extraer enlaces rápidamente
				links = set()
				soup = BeautifulSoup(response.text, 'html.parser')
				
				# Agregar la URL principal si es accesible
				links.add(url)
				
				# Links en <a> tags
				for tag in soup.find_all('a', href=True):
					href = tag['href']
					absolute_url = urljoin(url, href)
					parsed_base = urlparse(url)
					parsed_link = urlparse(absolute_url)
					if parsed_link.netloc == parsed_base.netloc or not parsed_link.netloc:
						links.add(absolute_url)
				
				# Links en formularios
				for form in soup.find_all('form', action=True):
					action = form['action']
					absolute_url = urljoin(url, action)
					parsed_base = urlparse(url)
					parsed_link = urlparse(absolute_url)
					if parsed_link.netloc == parsed_base.netloc or not parsed_link.netloc:
						links.add(absolute_url)
				
				# Links en <link> tags (CSS, etc)
				for tag in soup.find_all('link', href=True):
					href = tag['href']
					absolute_url = urljoin(url, href)
					parsed_base = urlparse(url)
					parsed_link = urlparse(absolute_url)
					if parsed_link.netloc == parsed_base.netloc or not parsed_link.netloc:
						links.add(absolute_url)
				
				# Links en <script src>
				for tag in soup.find_all('script', src=True):
					href = tag['src']
					absolute_url = urljoin(url, href)
					parsed_base = urlparse(url)
					parsed_link = urlparse(absolute_url)
					if parsed_link.netloc == parsed_base.netloc or not parsed_link.netloc:
						links.add(absolute_url)
				
				self.root.after(0, lambda: self._update_progress(80, "Procesando enlaces encontrados..."))
				
				# Filtrar y ordenar enlaces (solo URLs válidas)
				valid_links = []
				for link in links:
					if link and link.strip() and (link.startswith('http://') or link.startswith('https://')):
						valid_links.append(link.strip())
				
				self.discovered_links = sorted(list(set(valid_links)))  # Eliminar duplicados
				
				# Debug: imprimir enlaces encontrados
				print(f"[DEBUG] Enlaces encontrados: {len(self.discovered_links)}")
				if len(self.discovered_links) > 0:
					print(f"[DEBUG] Primeros 5 enlaces: {self.discovered_links[:5]}")
				
				self.root.after(0, lambda: self._update_progress(100, "¡Completado!"))
				
				# Esperar un momento para mostrar 100%
				time.sleep(0.3)
				
				# Actualizar UI en el thread principal
				self.root.after(0, self._hide_progress_bar)
				self.root.after(0, self._show_discovered_links, self.discovered_links, False, False, tech_info)
				self.root.after(0, lambda: self._update_status(f">>> {len(self.discovered_links)} LINKS FOUND"))
			elif response.status_code == 403:
				# Error 403: Forbidden
				self.root.after(0, lambda: self._update_progress(100, ">>> ACCESS FORBIDDEN (403)"))
				time.sleep(0.3)
				self.root.after(0, self._hide_progress_bar)
				error_msg = (
					f"Error 403 - Forbidden\n\n"
					f"El servidor rechazó el acceso a:\n{url}\n\n"
					f"Posibles causas:\n"
					f"• Protección por WAF (Web Application Firewall)\n"
					f"• Restricciones de acceso configuradas\n"
					f"• Recurso requiere autenticación\n"
					f"• Bloqueo por IP o geolocalización\n\n"
					f"Esto puede ser normal si el recurso está protegido."
				)
				self.root.after(0, lambda: messagebox.showwarning("Acceso Prohibido (403)", error_msg))
				self.root.after(0, lambda: self._update_status(f">>> 403 FORBIDDEN - {url}"))
				# Aún así, mostrar la URL principal como descubierta
				self.root.after(0, lambda: self._show_discovered_links([url], error_403=True))
				
			elif response.status_code == 401:
				# Error 401: Unauthorized
				self.root.after(0, lambda: self._update_progress(100, ">>> UNAUTHORIZED (401)"))
				time.sleep(0.3)
				self.root.after(0, self._hide_progress_bar)
				error_msg = (
					f"Error 401 - Unauthorized\n\n"
					f"El servidor requiere autenticación para:\n{url}\n\n"
					f"Esto es normal si el recurso está protegido."
				)
				self.root.after(0, lambda: messagebox.showinfo("Requiere Autenticación (401)", error_msg))
				self.root.after(0, lambda: self._update_status(f">>> 401 UNAUTHORIZED - {url}"))
				self.root.after(0, lambda: self._show_discovered_links([url], error_401=True))
				
			else:
				self.root.after(0, self._hide_progress_bar)
				error_msg = (
					f"No se pudo acceder a la URL.\n\n"
					f"Código de estado: {response.status_code}\n"
					f"URL: {url}\n\n"
					f"Verifica que la URL sea correcta y esté accesible."
				)
				self.root.after(0, lambda: messagebox.showerror("Error de Acceso", error_msg))
				self.root.after(0, lambda: self._update_status(f">>> ERROR {response.status_code} - {url}"))
			
		except Exception as e:
			self.root.after(0, self._hide_progress_bar)
			self.root.after(0, lambda: messagebox.showerror("Error", f"Error al descubrir enlaces: {str(e)}"))
			self.root.after(0, lambda: self._update_status("❌ Error al descubrir enlaces"))
		finally:
			self.is_discovering = False
	
	def _show_discovered_links(self, links: List[str], error_403: bool = False, error_401: bool = False, tech_info: Optional[Dict[str, Any]] = None):
		"""Muestra los enlaces descubiertos y información de tecnologías"""
		self._clear_results_frame()
		
		# Frame superior con título y estadísticas
		header_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		header_frame.pack(fill=tk.X, padx=10, pady=10)
		
		# Título estilo terminal/hacker
		title = tk.Label(
			header_frame,
			text=f"[DISCOVERED LINKS]",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent']
		)
		title.pack(side=tk.LEFT)
		
		# Contador estilo terminal
		count_label = tk.Label(
			header_frame,
			text=f">>> {len(links)} FOUND",
			font=('Consolas', 10),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		count_label.pack(side=tk.LEFT, padx=(10, 0))
		
		# Frame con scrollbar mejorado estilo terminal
		scroll_frame = tk.Frame(self.results_frame, bg=self.colors['bg_dark'])
		scroll_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
		
		# Scrollbar vertical
		v_scrollbar = tk.Scrollbar(scroll_frame, orient=tk.VERTICAL)
		v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Scrollbar horizontal
		h_scrollbar = tk.Scrollbar(scroll_frame, orient=tk.HORIZONTAL)
		h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
		
		# Usar Text widget estilo terminal
		links_text = tk.Text(
			scroll_frame,
			font=('Consolas', 9),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			yscrollcommand=v_scrollbar.set,
			xscrollcommand=h_scrollbar.set,
			relief=tk.SOLID,
			bd=1,
			wrap=tk.WORD,  # Wrap para URLs largas
			selectbackground=self.colors['accent'],
			selectforeground='#000000',
			insertbackground=self.colors['accent'],
			highlightbackground=self.colors['accent'],
			highlightthickness=1
		)
		links_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		
		v_scrollbar.config(command=links_text.yview)
		h_scrollbar.config(command=links_text.xview)
		
		# Configurar tags estilo terminal
		links_text.tag_config('bold', font=('Consolas', 9, 'bold'), foreground=self.colors['accent'])
		links_text.tag_config('link', foreground=self.colors['cyan'])
		links_text.tag_config('error', foreground=self.colors['critical'])
		
		# Agregar enlaces al texto estilo terminal
		if error_403:
			links_text.insert(tk.END, ">>> ERROR 403 - FORBIDDEN\n\n", 'error')
			links_text.insert(tk.END, "SERVER REJECTED ACCESS\n", 'bold')
			links_text.insert(tk.END, "POSSIBLE CAUSES:\n", 'bold')
			links_text.insert(tk.END, "  - WAF (Web Application Firewall) protection\n")
			links_text.insert(tk.END, "  - Access restrictions configured\n")
			links_text.insert(tk.END, "  - Resource requires authentication\n")
			links_text.insert(tk.END, "  - IP or geolocation blocking\n\n")
			if links and len(links) > 0:
				links_text.insert(tk.END, f">>> URL ATTEMPTED:\n", 'bold')
				for i, link in enumerate(links, 1):
					links_text.insert(tk.END, f"[{i:3d}] ", 'bold')
					links_text.insert(tk.END, f"{link}\n", 'error')
		elif error_401:
			links_text.insert(tk.END, ">>> ERROR 401 - UNAUTHORIZED\n\n", 'error')
			links_text.insert(tk.END, "AUTHENTICATION REQUIRED\n", 'bold')
			links_text.insert(tk.END, "This is normal if the resource is protected.\n\n", 'bold')
			if links and len(links) > 0:
				links_text.insert(tk.END, f">>> URL REQUIRES AUTH:\n", 'bold')
				for i, link in enumerate(links, 1):
					links_text.insert(tk.END, f"[{i:3d}] ", 'bold')
					links_text.insert(tk.END, f"{link}\n", 'error')
		elif links and len(links) > 0:
			links_text.insert(tk.END, f">>> {len(links)} LINKS DISCOVERED:\n\n", 'bold')
			
			for i, link in enumerate(links, 1):
				# Mostrar número y URL estilo terminal
				links_text.insert(tk.END, f"[{i:3d}] ", 'bold')
				links_text.insert(tk.END, f"{link}\n", 'link')
			
			links_text.insert(tk.END, f"\n>>> SELECT AND COPY LINKS AS NEEDED\n")
		else:
			links_text.insert(tk.END, ">>> NO LINKS FOUND\n\n", 'error')
			links_text.insert(tk.END, "POSSIBLE REASONS:\n", 'bold')
			links_text.insert(tk.END, "  - Page has no internal links\n")
			links_text.insert(tk.END, "  - Links are in JavaScript (requires execution)\n")
			links_text.insert(tk.END, "  - Page requires authentication\n")
			links_text.insert(tk.END, "  - Access blocked\n")
		
		links_text.config(state=tk.DISABLED)  # Solo lectura
		
		# Guardar referencia para poder copiar
		self.links_text_widget = links_text
		
		# Guardar URL actual y tech_info para análisis avanzados
		if hasattr(self, 'selected_url'):
			self.current_analysis_url = self.selected_url
		else:
			self.current_analysis_url = None
		self.current_tech_info = tech_info
		
		# Frame para botones de análisis avanzado
		if not error_403 and not error_401 and self.current_analysis_url:
			advanced_frame = tk.Frame(self.results_frame, bg=self.colors['bg_dark'])
			advanced_frame.pack(fill=tk.X, padx=10, pady=10)
			
			advanced_title = tk.Label(
				advanced_frame,
				text="[ADVANCED ANALYSIS OPTIONS]",
				font=('Consolas', 11, 'bold'),
				bg=self.colors['bg_dark'],
				fg=self.colors['cyan'],
				anchor='w'
			)
			advanced_title.pack(fill=tk.X, padx=5, pady=5)
			
			advanced_border = tk.Frame(advanced_frame, bg=self.colors['cyan'], height=1)
			advanced_border.pack(fill=tk.X, padx=5)
			
			# Grid de botones (2 columnas)
			buttons_grid = tk.Frame(advanced_frame, bg=self.colors['bg_dark'])
			buttons_grid.pack(fill=tk.X, padx=5, pady=10)
			
			# Botones de análisis avanzado
			advanced_buttons = [
				("🔍 SUBDOMAINS", self._analyze_subdomains, 0, 0),
				("🔬 TECH FINGERPRINT", self._analyze_tech_fingerprint, 0, 1),
				("🌐 API DISCOVERY", self._analyze_api_discovery, 0, 2),
				("💾 BACKUP FILES", self._analyze_backup_files, 1, 0),
				("⚙️ CONFIG FILES", self._analyze_config_files, 1, 1),
				("📄 SOURCE CODE", self._analyze_source_code, 1, 2),
				("❌ ERROR PAGES", self._analyze_error_pages, 2, 0),
				("🤖 ROBOTS.TXT", self._analyze_robots_txt, 2, 1),
				("🗺️ SITEMAP", self._analyze_sitemap, 2, 2),
				("📜 JAVASCRIPT", self._analyze_javascript, 3, 0),
			]
			
			for text, command, row, col in advanced_buttons:
				btn = tk.Button(
					buttons_grid,
					text=text,
					font=('Consolas', 9, 'bold'),
					bg=self.colors['bg_medium'],
					fg=self.colors['cyan'],
					activebackground=self.colors['bg_light'],
					activeforeground=self.colors['accent'],
					relief=tk.SOLID,
					bd=1,
					padx=10,
					pady=8,
					cursor='hand2',
					command=command,
					highlightbackground=self.colors['cyan'],
					highlightthickness=1,
					wraplength=120
				)
				btn.grid(row=row, column=col, padx=5, pady=5, sticky='ew')
			
			# Configurar columnas para que se expandan
			for i in range(3):
				buttons_grid.columnconfigure(i, weight=1)
		
		# Botón para continuar con análisis estilo terminal
		continue_btn = tk.Button(
			self.results_frame,
			text=">>> CONTINUE WITH DAST ANALYSIS <<<",
			font=('Consolas', 10, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['cyan'],
			activebackground=self.colors['bg_light'],
			activeforeground=self.colors['cyan'],
			relief=tk.SOLID,
			bd=2,
			padx=20,
			pady=10,
			cursor='hand2',
			command=self._start_dast_analysis,
			highlightbackground=self.colors['cyan'],
			highlightthickness=2
		)
		continue_btn.pack(pady=10)
		
		# Mostrar información de tecnologías detectadas
		if tech_info and not error_403 and not error_401:
			tech_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
			tech_frame.pack(fill=tk.X, padx=10, pady=10)
			
			tech_title = tk.Label(
				tech_frame,
				text="[TECHNOLOGY DETECTION - HACKER INFO]",
				font=('Consolas', 11, 'bold'),
				bg=self.colors['bg_medium'],
				fg=self.colors['cyan'],
				anchor='w'
			)
			tech_title.pack(fill=tk.X, padx=10, pady=5)
			
			tech_border = tk.Frame(tech_frame, bg=self.colors['cyan'], height=1)
			tech_border.pack(fill=tk.X, padx=10)
			
			tech_text = tk.Text(
				tech_frame,
				font=('Consolas', 9),
				bg=self.colors['bg_light'],
				fg=self.colors['cyan'],
				height=12,
				wrap=tk.WORD,
				relief=tk.SOLID,
				bd=1
			)
			tech_text.pack(fill=tk.X, padx=10, pady=5)
			
			# Configurar tags
			tech_text.tag_config('bold', font=('Consolas', 9, 'bold'), foreground=self.colors['cyan'])
			tech_text.tag_config('highlight', foreground=self.colors['accent'])
			
			# Agregar información de tecnologías
			if tech_info.get('technologies'):
				tech_text.insert(tk.END, ">>> TECHNOLOGIES DETECTED:\n", 'bold')
				for tech in tech_info['technologies'][:10]:
					tech_text.insert(tk.END, f"  • {tech}\n")
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('frameworks'):
				tech_text.insert(tk.END, ">>> FRAMEWORKS:\n", 'bold')
				for fw in tech_info['frameworks']:
					tech_text.insert(tk.END, f"  • {fw}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('server_info'):
				tech_text.insert(tk.END, ">>> SERVER INFO:\n", 'bold')
				for key, value in tech_info['server_info'].items():
					tech_text.insert(tk.END, f"  • {key}: {value}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('version_info'):
				tech_text.insert(tk.END, ">>> VERSIONS DETECTED:\n", 'bold')
				for key, value in tech_info['version_info'].items():
					tech_text.insert(tk.END, f"  • {key}: {value}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('useful_info'):
				tech_text.insert(tk.END, ">>> USEFUL PATHS/ENDPOINTS:\n", 'bold')
				for info in tech_info['useful_info'][:10]:
					tech_text.insert(tk.END, f"  • {info}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			# Información avanzada
			if tech_info.get('subdomains'):
				tech_text.insert(tk.END, f">>> SUBDOMAINS FOUND: {len(tech_info['subdomains'])}\n", 'bold')
				for sub in tech_info['subdomains'][:5]:
					tech_text.insert(tk.END, f"  • {sub.get('subdomain')} (Status: {sub.get('status')})\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('api_endpoints'):
				tech_text.insert(tk.END, f">>> API ENDPOINTS: {len(tech_info['api_endpoints'])}\n", 'bold')
				for api in tech_info['api_endpoints'][:5]:
					tech_text.insert(tk.END, f"  • {api.get('url')}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('backup_files'):
				tech_text.insert(tk.END, f">>> ⚠️ BACKUP FILES: {len(tech_info['backup_files'])}\n", 'bold')
				for backup in tech_info['backup_files'][:5]:
					tech_text.insert(tk.END, f"  • {backup.get('url')}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('config_files'):
				tech_text.insert(tk.END, f">>> ⚠️ CONFIG FILES: {len(tech_info['config_files'])}\n", 'bold')
				for config in tech_info['config_files'][:5]:
					tech_text.insert(tk.END, f"  • {config.get('url')} ({config.get('file')})\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('source_code_exposed'):
				tech_text.insert(tk.END, f">>> ⚠️ SOURCE CODE EXPOSED: {len(tech_info['source_code_exposed'])}\n", 'bold')
				for source in tech_info['source_code_exposed'][:5]:
					tech_text.insert(tk.END, f"  • {source.get('url')}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('robots_txt', {}).get('disallowed_paths'):
				tech_text.insert(tk.END, ">>> ROBOTS.TXT PATHS:\n", 'bold')
				for path in tech_info['robots_txt']['disallowed_paths'][:5]:
					tech_text.insert(tk.END, f"  • {path}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('sitemap_info', {}).get('urls_discovered'):
				tech_text.insert(tk.END, f">>> SITEMAP URLs: {len(tech_info['sitemap_info']['urls_discovered'])}\n", 'bold')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('js_endpoints'):
				tech_text.insert(tk.END, f">>> JS ENDPOINTS: {len(tech_info['js_endpoints'])}\n", 'bold')
				for js in tech_info['js_endpoints'][:5]:
					tech_text.insert(tk.END, f"  • {js.get('url')}\n", 'highlight')
				tech_text.insert(tk.END, "\n")
			
			if tech_info.get('recommendations'):
				tech_text.insert(tk.END, ">>> HACKER RECOMMENDATIONS:\n", 'bold')
				for rec in tech_info['recommendations'][:10]:
					tech_text.insert(tk.END, f"  • {rec}\n", 'highlight')
			
			tech_text.config(state=tk.DISABLED)
		
		self._update_status(f">>> {len(links)} LINKS FOUND - READY FOR ANALYSIS")
	
	def _start_sast_analysis(self):
		"""Inicia el análisis SAST"""
		folder = self.folder_entry.get().strip()
		
		if not folder or not Path(folder).exists():
			messagebox.showerror("Error", "Por favor selecciona una carpeta válida")
			return
		
		level = self.analysis_level.get()
		
		# Mostrar barra de progreso
		self._show_progress_bar()
		self._update_status(f"🔍 Iniciando análisis SAST de {folder} (nivel: {level})...")
		
		# Ejecutar en thread separado
		thread = threading.Thread(target=self._sast_analysis_thread, args=(folder, level))
		thread.daemon = True
		thread.start()
	
	def _sast_analysis_thread(self, folder: str, level: str):
		"""Thread para análisis SAST con barra de progreso y vulnerabilidades seleccionadas"""
		try:
			from pathlib import Path
			import os
			
			# Obtener vulnerabilidades seleccionadas
			selected = [name for name, var in self.selected_vulnerabilities.items() if isinstance(var, tk.BooleanVar) and var.get()]
			
			if not selected:
				self.root.after(0, self._hide_progress_bar)
				self.root.after(0, lambda: messagebox.showwarning("Advertencia", "Por favor selecciona al menos una vulnerabilidad"))
				return
			
			self.root.after(0, lambda: self._update_progress(5, f"Analizando {len(selected)} tipos de vulnerabilidades..."))
			
			# Contar archivos a analizar
			self.root.after(0, lambda: self._update_progress(10, "Buscando archivos a analizar..."))
			
			extensions = ['.py', '.js', '.ts', '.java', '.cpp', '.c', '.go', '.php', '.rb', '.cs']
			files_to_analyze = []
			for ext in extensions:
				files_to_analyze.extend(list(Path(folder).rglob(f'*{ext}')))
			
			total_files = len(files_to_analyze)
			
			if total_files == 0:
				self.root.after(0, self._hide_progress_bar)
				self.root.after(0, lambda: messagebox.showwarning("Advertencia", "No se encontraron archivos para analizar"))
				return
			
			self.root.after(0, lambda: self._update_progress(15, f"Analizando {total_files} archivos..."))
			
			# Inicializar motor
			engine = SASTEngine(analysis_level=level, parallel=True)
			
			# Filtrar detectores según selección
			detector_map = {
				'Hardcoded Secrets': 'HardcodedSecretsDetector',
				'SQL Injection': 'SQLInjectionDetector',
				'Input Validation': 'ValidationDetector',
				'XSS': 'XSSDetector',
				'SSRF': 'SSRFDetector',
				'Path Traversal': 'PathTraversalDetector',
				'Command Injection': 'CommandInjectionDetector',
				'XXE': 'XXEDetector',
				'CSRF': 'CSRFDetector',
				'Data Flow': 'DataFlowDetector',
				'Dependencies': 'DependenciesDetector',
				'Race Conditions': 'RaceConditionDetector',
				'Weak Cryptography': 'CryptoWeaknessDetector',
				'Session Management': 'SessionManagementDetector',
				'LDAP Injection': 'LDAPInjectionDetector',
				'XPath Injection': 'XPathInjectionDetector',
				'Template Injection': 'TemplateInjectionDetector',
				'Open Redirect': 'OpenRedirectDetector',
				'Mass Assignment': 'MassAssignmentDetector',
				'Insecure Deserialization': 'InsecureDeserializationDetector',
				'File Upload': 'FileUploadDetector',
				'Sensitive Logging': 'LoggingSensitiveDetector',
				'Insecure Random': 'InsecureRandomDetector',
				'Business Logic': 'BusinessLogicDetector',
				'Complex Vulnerabilities': 'ComplexVulnsDetector'
			}
			
			# Filtrar detectores
			selected_detector_names = [detector_map.get(v, '') for v in selected if v in detector_map]
			engine.detectors = [d for d in engine.detectors if d.__class__.__name__ in selected_detector_names]
			
			# Analizar archivos con progreso
			all_results = []
			for i, file_path in enumerate(files_to_analyze[:100]):  # Limitar a 100 archivos
				try:
					progress = 15 + int((i / min(total_files, 100)) * 75)
					self.root.after(0, lambda p=progress, f=file_path.name: self._update_progress(p, f"Analizando: {f}..."))
					
					file_results = engine.analyze_file(str(file_path))
					all_results.extend(file_results)
					
					time.sleep(0.01)
				except Exception:
					continue
			
			self.root.after(0, lambda: self._update_progress(95, "Procesando resultados..."))
			time.sleep(0.2)
			
			self.current_findings = all_results
			
			self.root.after(0, lambda: self._update_progress(100, "¡Análisis completado!"))
			time.sleep(0.3)
			
			# Actualizar UI
			self.root.after(0, self._hide_progress_bar)
			self.root.after(0, self._show_sast_results, all_results)
			
		except Exception as e:
			self.root.after(0, self._hide_progress_bar)
			self.root.after(0, lambda: messagebox.showerror("Error", f"Error en análisis SAST: {str(e)}"))
			self.root.after(0, lambda: self._update_status("❌ Error en análisis SAST"))
	
	def _start_dast_analysis(self):
		"""Inicia el análisis DAST"""
		url = self.url_entry.get().strip()
		
		if not url or url == "https://":
			messagebox.showerror("Error", "Por favor ingresa una URL válida")
			return
		
		# Validar URL
		try:
			parsed = urlparse(url)
			if not parsed.scheme:
				url = "https://" + url
		except Exception:
			messagebox.showerror("Error", "URL inválida")
			return
		
		level = self.dast_level.get()
		
		# Mostrar barra de progreso
		self._show_progress_bar()
		self._update_status(f"🔍 Iniciando análisis DAST de {url} (nivel: {level})...")
		
		# Ejecutar en thread separado
		thread = threading.Thread(target=self._dast_analysis_thread, args=(url, level))
		thread.daemon = True
		thread.start()
	
	def _dast_analysis_thread(self, url: str, level: str):
		"""Thread para análisis DAST con barra de progreso y vulnerabilidades seleccionadas"""
		try:
			# Obtener vulnerabilidades seleccionadas
			selected = [name for name, var in self.selected_vulnerabilities.items() if isinstance(var, tk.BooleanVar) and var.get()]
			
			if not selected:
				self.root.after(0, self._hide_progress_bar)
				self.root.after(0, lambda: messagebox.showwarning("Advertencia", "Por favor selecciona al menos una vulnerabilidad"))
				return
			
			self.root.after(0, lambda: self._update_progress(5, f"Analizando {len(selected)} tipos de vulnerabilidades..."))
			
			self.root.after(0, lambda: self._update_progress(10, "Inicializando motor DAST..."))
			
			engine = DASTEngine(analysis_level=level, max_depth=3, timeout=10)
			
			# Filtrar scanners según selección
			scanner_map = {
				'Security Headers': 'HeadersScanner',
				'Information Disclosure': 'InfoDisclosureScanner',
				'SQL Injection': 'SQLInjectionScanner',
				'XSS': 'XSSScanner',
				'SSRF': 'SSRFScanner',
				'Path Traversal': 'PathTraversalScanner',
				'CSRF': 'CSRFScanner',
				'IDOR': 'IDORScanner',
				'JWT': 'JWTScanner',
				'CORS': 'CORSScanner',
				'REST API': 'RESTAnalyzer',
				'Rate Limiting': 'RateLimitingAnalyzer',
				'Fuzzing': 'Fuzzer',
				'Authorization': 'AuthorizationScanner',
				'Timing Attacks': 'TimingScanner',
				'Clickjacking': 'ClickjackingScanner',
				'NoSQL Injection': 'NoSQLInjectionScanner',
				'Weak Cryptography': 'WeakCryptoScanner'
			}
			
			# Filtrar scanners
			selected_scanner_names = [scanner_map.get(v, '') for v in selected if v in scanner_map]
			engine.scanners = [s for s in engine.scanners if s.__class__.__name__ in selected_scanner_names]
			
			self.root.after(0, lambda: self._update_progress(20, "Crawleando aplicación web..."))
			
			# Crawlear primero
			from .dast.crawler import WebCrawler
			crawler = WebCrawler(url, max_depth=2, timeout=10)
			endpoints = crawler.crawl()
			
			self.root.after(0, lambda: self._update_progress(50, f"Escaneando {len(endpoints)} endpoints..."))
			
			# Escanear endpoints
			all_results = []
			for i, endpoint in enumerate(endpoints):
				progress = 50 + int((i / max(len(endpoints), 1)) * 40)
				self.root.after(0, lambda p=progress, idx=i+1, total=len(endpoints): self._update_progress(p, f"Escaneando endpoint {idx}/{total}..."))
				
				for scanner in engine.scanners:
					try:
						findings = scanner.scan(endpoint)
						all_results.extend(findings)
					except Exception:
						continue
				
				time.sleep(0.05)
			
			self.root.after(0, lambda: self._update_progress(95, "Procesando resultados..."))
			time.sleep(0.2)
			
			self.current_findings = all_results
			
			self.root.after(0, lambda: self._update_progress(100, "¡Análisis completado!"))
			time.sleep(0.3)
			
			# Actualizar UI
			self.root.after(0, self._hide_progress_bar)
			self.root.after(0, self._show_dast_results, all_results)
			
		except Exception as e:
			self.root.after(0, self._hide_progress_bar)
			self.root.after(0, lambda: messagebox.showerror("Error", f"Error en análisis DAST: {str(e)}"))
			self.root.after(0, lambda: self._update_status("❌ Error en análisis DAST"))
	
	def _show_sast_results(self, results: List[Dict[str, Any]]):
		"""Muestra los resultados del análisis SAST"""
		self._clear_results_frame()
		
		# Frame superior con título estilo terminal
		header_frame = tk.Frame(self.results_frame, bg=self.colors['bg_dark'])
		header_frame.pack(fill=tk.X, padx=10, pady=10)
		
		# Título estilo hacker/terminal
		title = tk.Label(
			header_frame,
			text=f"[SAST ANALYSIS RESULTS]",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent']
		)
		title.pack(side=tk.LEFT)
		
		# Contador estilo terminal
		count_label = tk.Label(
			header_frame,
			text=f">>> {len(results)} VULNERABILITIES FOUND",
			font=('Consolas', 10),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		count_label.pack(side=tk.LEFT, padx=(10, 0))
		
		# Actualizar score de seguridad
		self._update_security_score(results)
		
		# Agrupar por severidad
		by_severity = {}
		for finding in results:
			severity = finding.get('severity', 'unknown')
			if severity not in by_severity:
				by_severity[severity] = []
			by_severity[severity].append(finding)
		
		# Mostrar estadísticas
		stats_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		stats_frame.pack(fill=tk.X, padx=10, pady=10)
		
		severity_colors = {
			'critical': self.colors['critical'],
			'high': '#ff6b6b',
			'medium': self.colors['warning'],
			'low': self.colors['success'],
			'info': self.colors['accent']
		}
		
		for severity in ['critical', 'high', 'medium', 'low', 'info']:
			count = len(by_severity.get(severity, []))
			if count > 0:
				stat_label = tk.Label(
					stats_frame,
					text=f"{severity.upper()}: {count}",
					font=('Arial', 10, 'bold'),
					bg=severity_colors.get(severity, self.colors['text']),
					fg='#000000' if severity in ['low', 'info'] else '#ffffff',
					padx=15,
					pady=5,
					relief=tk.RAISED,
					bd=2
				)
				stat_label.pack(side=tk.LEFT, padx=5)
		
		# Área de texto con scroll mejorado para resultados
		text_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Frame con scrollbar personalizado
		scroll_container = tk.Frame(text_frame, bg=self.colors['bg_medium'])
		scroll_container.pack(fill=tk.BOTH, expand=True)
		
		# Scrollbar vertical
		v_scrollbar = tk.Scrollbar(scroll_container, orient=tk.VERTICAL)
		v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Scrollbar horizontal
		h_scrollbar = tk.Scrollbar(scroll_container, orient=tk.HORIZONTAL)
		h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
		
		results_text = tk.Text(
			scroll_container,
			font=('Consolas', 9),
			bg=self.colors['bg_light'],
			fg=self.colors['text'],
			wrap=tk.NONE,  # Sin wrap para mejor scroll horizontal
			relief=tk.FLAT,
			bd=0,
			yscrollcommand=v_scrollbar.set,
			xscrollcommand=h_scrollbar.set
		)
		results_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		
		v_scrollbar.config(command=results_text.yview)
		h_scrollbar.config(command=results_text.xview)
		
		# Configurar tags para colores estilo terminal
		results_text.tag_config('critical', foreground=self.colors['critical'], font=('Consolas', 9, 'bold'))
		results_text.tag_config('high', foreground=self.colors['orange'], font=('Consolas', 9, 'bold'))
		results_text.tag_config('medium', foreground=self.colors['warning'], font=('Consolas', 9, 'bold'))
		results_text.tag_config('low', foreground=self.colors['accent'], font=('Consolas', 9))
		results_text.tag_config('info', foreground=self.colors['cyan'], font=('Consolas', 9))
		results_text.tag_config('bold', font=('Consolas', 9, 'bold'), foreground=self.colors['accent'])
		
		# Mostrar resultados con formato estilo terminal/hacker
		for i, finding in enumerate(results[:100], 1):  # Mostrar primeros 100
			severity = finding.get('severity', 'unknown')
			title = finding.get('title', 'Sin título')
			line = finding.get('line', 0)
			file_path = finding.get('file_path', '')
			url = finding.get('url', '')
			description = finding.get('description', '')[:300]
			
			# Símbolos según severidad estilo terminal
			severity_symbol = {
				'critical': '[!!!]',
				'high': '[!!]',
				'medium': '[!]',
				'low': '[-]',
				'info': '[i]'
			}
			symbol = severity_symbol.get(severity, '[?]')
			
			results_text.insert(tk.END, f"\n{'='*80}\n")
			results_text.insert(tk.END, f"{symbol} [{severity.upper()}] {title}\n", severity)
			if file_path:
				results_text.insert(tk.END, f">>> FILE: {file_path}")
				if line:
					results_text.insert(tk.END, f" (LINE {line})")
				results_text.insert(tk.END, "\n")
			if url:
				results_text.insert(tk.END, f">>> URL: {url}\n")
			results_text.insert(tk.END, f">>> DESC: {description}...\n")
		
		results_text.config(state=tk.DISABLED)
		
		# Botones de exportación estilo videojuego
		export_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		export_frame.pack(fill=tk.X, padx=10, pady=10)
		
		if EXCEL_AVAILABLE:
			export_excel_btn = tk.Button(
				export_frame,
				text="📊 EXCEL",
				font=('Arial', 10, 'bold'),
				bg=self.colors['accent'],
				fg='white',
				activebackground='#ff6b8a',
				relief=tk.RAISED,
				bd=3,
				padx=15,
				pady=8,
				cursor='hand2',
				command=lambda: self._export_results('excel')
			)
			export_excel_btn.pack(side=tk.LEFT, padx=5)
		
		if JSON_AVAILABLE:
			export_json_btn = tk.Button(
				export_frame,
				text="📄 JSON",
				font=('Arial', 10, 'bold'),
				bg=self.colors['accent'],
				fg='white',
				activebackground='#ff6b8a',
				relief=tk.RAISED,
				bd=3,
				padx=15,
				pady=8,
				cursor='hand2',
				command=lambda: self._export_results('json')
			)
			export_json_btn.pack(side=tk.LEFT, padx=5)
		
		# Botón para exportar a TXT estilo videojuego
		export_txt_btn = tk.Button(
			export_frame,
			text="📝 TXT",
			font=('Arial', 10, 'bold'),
			bg=self.colors['accent'],
			fg='white',
			activebackground='#ff6b8a',
			relief=tk.RAISED,
			bd=3,
			padx=15,
			pady=8,
			cursor='hand2',
			command=lambda: self._export_results('txt')
		)
		export_txt_btn.pack(side=tk.LEFT, padx=5)
		
		self._update_status(f"Análisis completado: {len(results)} vulnerabilidades encontradas")
	
	def _show_dast_results(self, results: List[Dict[str, Any]]):
		"""Muestra los resultados del análisis DAST"""
		self._clear_results_frame()
		
		# Frame superior con título estilo terminal
		header_frame = tk.Frame(self.results_frame, bg=self.colors['bg_dark'])
		header_frame.pack(fill=tk.X, padx=10, pady=10)
		
		# Título estilo hacker/terminal
		title = tk.Label(
			header_frame,
			text=f"[DAST ANALYSIS RESULTS]",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['cyan']
		)
		title.pack(side=tk.LEFT)
		
		# Contador estilo terminal
		count_label = tk.Label(
			header_frame,
			text=f">>> {len(results)} VULNERABILITIES FOUND",
			font=('Consolas', 10),
			bg=self.colors['bg_dark'],
			fg=self.colors['text_secondary']
		)
		count_label.pack(side=tk.LEFT, padx=(10, 0))
		
		# Actualizar score de seguridad
		self._update_security_score(results)
		
		# Reutilizar el resto de la lógica de _show_sast_results
		# Agrupar por severidad
		by_severity = {}
		for finding in results:
			severity = finding.get('severity', 'unknown')
			if severity not in by_severity:
				by_severity[severity] = []
			by_severity[severity].append(finding)
		
		# Mostrar estadísticas
		stats_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		stats_frame.pack(fill=tk.X, padx=10, pady=10)
		
		severity_colors = {
			'critical': self.colors['critical'],
			'high': '#ff6b6b',
			'medium': self.colors['warning'],
			'low': self.colors['success'],
			'info': self.colors['accent']
		}
		
		for severity in ['critical', 'high', 'medium', 'low', 'info']:
			count = len(by_severity.get(severity, []))
			if count > 0:
				stat_label = tk.Label(
					stats_frame,
					text=f"{severity.upper()}: {count}",
					font=('Arial', 10, 'bold'),
					bg=severity_colors.get(severity, self.colors['text']),
					fg='#000000' if severity in ['low', 'info'] else '#ffffff',
					padx=15,
					pady=5,
					relief=tk.RAISED,
					bd=2
				)
				stat_label.pack(side=tk.LEFT, padx=5)
		
		# Área de texto con scroll mejorado para resultados
		text_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Frame con scrollbar personalizado
		scroll_container = tk.Frame(text_frame, bg=self.colors['bg_medium'])
		scroll_container.pack(fill=tk.BOTH, expand=True)
		
		# Scrollbar vertical
		v_scrollbar = tk.Scrollbar(scroll_container, orient=tk.VERTICAL)
		v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Scrollbar horizontal
		h_scrollbar = tk.Scrollbar(scroll_container, orient=tk.HORIZONTAL)
		h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
		
		results_text = tk.Text(
			scroll_container,
			font=('Consolas', 9),
			bg=self.colors['bg_light'],
			fg=self.colors['text'],
			wrap=tk.NONE,  # Sin wrap para mejor scroll horizontal
			relief=tk.FLAT,
			bd=0,
			yscrollcommand=v_scrollbar.set,
			xscrollcommand=h_scrollbar.set
		)
		results_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		
		v_scrollbar.config(command=results_text.yview)
		h_scrollbar.config(command=results_text.xview)
		
		# Mostrar resultados
		for i, finding in enumerate(results[:50], 1):  # Mostrar primeros 50
			severity = finding.get('severity', 'unknown')
			title_text = finding.get('title', 'Sin título')
			line = finding.get('line', 0)
			file_path = finding.get('file_path', '')
			url = finding.get('url', '')
			description = finding.get('description', '')[:200]
			
			results_text.insert(tk.END, f"\n{'='*80}\n")
			results_text.insert(tk.END, f"[{severity.upper()}] {title_text}\n", 'bold')
			if file_path:
				results_text.insert(tk.END, f"Archivo: {file_path} (Línea {line})\n")
			if url:
				results_text.insert(tk.END, f"URL: {url}\n")
			results_text.insert(tk.END, f"{description}...\n")
		
		results_text.config(state=tk.DISABLED)
		
		# Botones de exportación estilo videojuego
		export_frame = tk.Frame(self.results_frame, bg=self.colors['bg_medium'])
		export_frame.pack(fill=tk.X, padx=10, pady=10)
		
		if EXCEL_AVAILABLE:
			export_excel_btn = tk.Button(
				export_frame,
				text="📊 EXCEL",
				font=('Arial', 10, 'bold'),
				bg=self.colors['accent'],
				fg='white',
				activebackground='#ff6b8a',
				relief=tk.RAISED,
				bd=3,
				padx=15,
				pady=8,
				cursor='hand2',
				command=lambda: self._export_results('excel')
			)
			export_excel_btn.pack(side=tk.LEFT, padx=5)
		
		if JSON_AVAILABLE:
			export_json_btn = tk.Button(
				export_frame,
				text="📄 JSON",
				font=('Arial', 10, 'bold'),
				bg=self.colors['accent'],
				fg='white',
				activebackground='#ff6b8a',
				relief=tk.RAISED,
				bd=3,
				padx=15,
				pady=8,
				cursor='hand2',
				command=lambda: self._export_results('json')
			)
			export_json_btn.pack(side=tk.LEFT, padx=5)
		
		# Botón para exportar a TXT estilo videojuego
		export_txt_btn = tk.Button(
			export_frame,
			text="📝 TXT",
			font=('Arial', 10, 'bold'),
			bg=self.colors['accent'],
			fg='white',
			activebackground='#ff6b8a',
			relief=tk.RAISED,
			bd=3,
			padx=15,
			pady=8,
			cursor='hand2',
			command=lambda: self._export_results('txt')
		)
		export_txt_btn.pack(side=tk.LEFT, padx=5)
		
		self._update_status(f"✅ Análisis completado: {len(results)} vulnerabilidades encontradas")
	
	def _clear_results_frame(self):
		"""Limpia el frame de resultados"""
		for widget in self.results_frame.winfo_children():
			widget.destroy()
		
		# Ocultar mensaje inicial si existe
		if hasattr(self, 'results_initial_message'):
			self.results_initial_message = None
	
	def _export_results(self, format_type: str):
		"""Exporta los resultados"""
		if not self.current_findings:
			messagebox.showwarning("Advertencia", "No hay resultados para exportar")
			return
		
		try:
			if format_type == 'excel':
				if not EXCEL_AVAILABLE:
					messagebox.showerror("Error", "Exportación a Excel no disponible. Instala openpyxl: pip install openpyxl")
					return
				exporter = ExcelExporter()
				filename = filedialog.asksaveasfilename(
					defaultextension=".xlsx",
					filetypes=[("Excel files", "*.xlsx")]
				)
				if filename:
					exporter.export(self.current_findings, filename)
					messagebox.showinfo("Éxito", f"Resultados exportados a {filename}")
			
			elif format_type == 'json':
				if not JSON_AVAILABLE:
					messagebox.showerror("Error", "Exportación a JSON no disponible")
					return
				exporter = JSONExporter()
				filename = filedialog.asksaveasfilename(
					defaultextension=".json",
					filetypes=[("JSON files", "*.json")]
				)
				if filename:
					exporter.export(self.current_findings, filename)
					messagebox.showinfo("Éxito", f"Resultados exportados a {filename}")
			
			elif format_type == 'txt':
				filename = filedialog.asksaveasfilename(
					defaultextension=".txt",
					filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
				)
				if filename:
					self._export_to_txt(filename)
					messagebox.showinfo("Éxito", f"Resultados exportados a {filename}")
		
		except Exception as e:
			messagebox.showerror("Error", f"Error al exportar: {str(e)}")
	
	def _export_to_txt(self, filename: str):
		"""Exporta resultados a formato TXT"""
		from datetime import datetime
		
		with open(filename, 'w', encoding='utf-8') as f:
			f.write("=" * 80 + "\n")
			f.write("SENTINELCORE - REPORTE DE VULNERABILIDADES\n")
			f.write("=" * 80 + "\n\n")
			f.write(f"Fecha de análisis: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
			f.write(f"Total de vulnerabilidades: {len(self.current_findings)}\n\n")
			
			# Agrupar por severidad
			by_severity = {}
			for finding in self.current_findings:
				severity = finding.get('severity', 'unknown')
				if severity not in by_severity:
					by_severity[severity] = []
				by_severity[severity].append(finding)
			
			# Escribir estadísticas
			f.write("ESTADÍSTICAS POR SEVERIDAD\n")
			f.write("-" * 80 + "\n")
			for severity in ['critical', 'high', 'medium', 'low', 'info']:
				count = len(by_severity.get(severity, []))
				if count > 0:
					f.write(f"{severity.upper()}: {count}\n")
			f.write("\n" + "=" * 80 + "\n\n")
			
			# Escribir detalles de cada vulnerabilidad
			for i, finding in enumerate(self.current_findings, 1):
				f.write(f"\n{'=' * 80}\n")
				f.write(f"VULNERABILIDAD #{i}\n")
				f.write(f"{'=' * 80}\n")
				f.write(f"Título: {finding.get('title', 'Sin título')}\n")
				f.write(f"Severidad: {finding.get('severity', 'unknown').upper()}\n")
				f.write(f"Detector: {finding.get('detector', 'Unknown')}\n")
				
				if finding.get('file_path'):
					f.write(f"Archivo: {finding.get('file_path')}\n")
				if finding.get('line'):
					f.write(f"Línea: {finding.get('line')}\n")
				if finding.get('url'):
					f.write(f"URL: {finding.get('url')}\n")
				
				f.write(f"\nDescripción:\n{finding.get('description', 'Sin descripción')}\n")
				
				if finding.get('code_snippet'):
					f.write(f"\nCódigo:\n{finding.get('code_snippet')}\n")
				
				if finding.get('recommendation'):
					f.write(f"\nRecomendación:\n{finding.get('recommendation')}\n")
				
				f.write("\n" + "-" * 80 + "\n")
	
	def _on_url_focus_in(self, event):
		"""Cuando el usuario hace focus en el campo URL"""
		if self.url_entry.get() == "https://":
			self.url_entry.delete(0, tk.END)
	
	def _on_url_focus_out(self, event):
		"""Cuando el usuario sale del campo URL"""
		if not self.url_entry.get().strip():
			self.url_entry.insert(0, "https://")
	
	def _show_progress_bar(self):
		"""Muestra la barra de progreso"""
		if not hasattr(self, 'progress_frame') or self.progress_frame.winfo_ismapped():
			return
		
		self.progress_frame.pack(fill=tk.X, pady=10)
		
		# Label de estado
		self.progress_label = tk.Label(
			self.progress_frame,
			text="Iniciando descubrimiento...",
			font=('Arial', 10),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent']
		)
		self.progress_label.pack(pady=(0, 5))
		
		# Barra de progreso
		self.progress_bar = ttk.Progressbar(
			self.progress_frame,
			mode='determinate',
			length=400,
			maximum=100
		)
		self.progress_bar.pack(fill=tk.X, padx=20)
		
		# Iniciar animación
		self.progress_bar['value'] = 0
	
	def _update_progress(self, value: int, message: str):
		"""Actualiza la barra de progreso"""
		if self.progress_bar:
			self.progress_bar['value'] = value
		if self.progress_label:
			self.progress_label.config(text=f"🔍 {message}")
		self.root.update_idletasks()
	
	def _hide_progress_bar(self):
		"""Oculta la barra de progreso"""
		if hasattr(self, 'progress_frame') and self.progress_frame.winfo_ismapped():
			self.progress_frame.pack_forget()
		self.progress_bar = None
		self.progress_label = None
	
	def _update_security_score(self, findings: List[Dict[str, Any]]):
		"""Actualiza el score de seguridad basado en los hallazgos"""
		if not findings:
			self.security_score = 100
		else:
			# Calcular score basado en severidad
			score = 100
			for finding in findings:
				severity = finding.get('severity', 'info')
				if severity == 'critical':
					score -= 10
				elif severity == 'high':
					score -= 5
				elif severity == 'medium':
					score -= 2
				elif severity == 'low':
					score -= 1
			
			self.security_score = max(0, min(100, score))
		
		# Actualizar label
		if hasattr(self, 'score_label'):
			self.score_label.config(text=str(self.security_score))
			
			# Cambiar color según score
			if self.security_score >= 80:
				self.score_label.config(fg=self.colors['success'])
			elif self.security_score >= 50:
				self.score_label.config(fg=self.colors['warning'])
			else:
				self.score_label.config(fg=self.colors['critical'])
	
	def _update_status(self, message: str):
		"""Actualiza la barra de estado estilo terminal"""
		self.status_bar.config(text=f">>> {message}")
	
	def run(self):
		"""Ejecuta la aplicación"""
		self.root.mainloop()


def main():
	"""Punto de entrada principal"""
	app = MainWindow()
	app.run()


if __name__ == '__main__':
	main()

