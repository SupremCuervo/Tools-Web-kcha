"""
Interfaz principal de SentinelCore con menú y navegación mejorada
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from pathlib import Path
import threading
import time
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin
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
	"""Ventana principal de SentinelCore con menú y navegación"""
	
	def __init__(self):
		"""Inicializa la ventana principal"""
		self.root = tk.Tk()
		self.root.title(">>> SENTINELCORE - SECURITY ANALYSIS ENGINE <<<")
		self.root.geometry("1600x1000")
		self.root.configure(bg='#0a0a0a')
		
		# Colores del tema tipo hacker/terminal
		self.colors = {
			'bg_dark': '#0a0a0a',
			'bg_medium': '#0d1117',
			'bg_light': '#161b22',
			'accent': '#00ff41',
			'success': '#00ff00',
			'warning': '#ffff00',
			'critical': '#ff0000',
			'text': '#00ff00',
			'text_secondary': '#00cc00',
			'cyan': '#00ffff',
			'orange': '#ff8800'
		}
		
		self.security_score = 100
		self.current_findings: List[Dict[str, Any]] = []
		self.discovered_links: List[str] = []
		self.selected_folder: Optional[str] = None
		self.selected_url: Optional[str] = None
		self.progress_bar: Optional[ttk.Progressbar] = None
		self.progress_label: Optional[tk.Label] = None
		self.is_discovering = False
		self.current_section = 'main'  # 'main', 'sast', 'dast'
		
		# Diccionarios de vulnerabilidades
		self.sast_vulnerabilities = {
			'basic': {
				'Hardcoded Secrets': 'Detecta contraseñas, API keys y secretos hardcodeados',
				'SQL Injection': 'Detecta vulnerabilidades de inyección SQL',
				'Input Validation': 'Detecta falta de validación de inputs'
			},
			'intermediate': {
				'XSS': 'Cross-Site Scripting - Detecta XSS reflejado y almacenado',
				'SSRF': 'Server-Side Request Forgery - Detecta requests no autorizados',
				'Path Traversal': 'Detecta acceso a archivos fuera del directorio',
				'Command Injection': 'Detecta ejecución de comandos insegura',
				'XXE': 'XML External Entity - Detecta vulnerabilidades XXE',
				'CSRF': 'Cross-Site Request Forgery - Detecta falta de tokens CSRF',
				'Data Flow': 'Análisis de flujo de datos',
				'Dependencies': 'Detecta dependencias vulnerables'
			},
			'advanced': {
				'Race Conditions': 'Detecta condiciones de carrera',
				'Weak Cryptography': 'Detecta criptografía débil (MD5, SHA1, etc)',
				'Session Management': 'Detecta problemas de gestión de sesiones',
				'LDAP Injection': 'Detecta inyección LDAP',
				'XPath Injection': 'Detecta inyección XPath',
				'Template Injection': 'Server-Side Template Injection (SSTI)',
				'Open Redirect': 'Detecta redirecciones abiertas',
				'Mass Assignment': 'Detecta asignación masiva sin protección',
				'Insecure Deserialization': 'Detecta deserialización insegura',
				'File Upload': 'Detecta problemas en subida de archivos',
				'Sensitive Logging': 'Detecta logging de información sensible',
				'Insecure Random': 'Detecta uso de random no criptográfico',
				'Business Logic': 'Detecta vulnerabilidades de lógica de negocio',
				'Complex Vulnerabilities': 'Vulnerabilidades complejas'
			}
		}
		
		self.dast_vulnerabilities = {
			'basic': {
				'Security Headers': 'Analiza headers de seguridad faltantes',
				'Information Disclosure': 'Detecta exposición de información sensible',
				'403 Bypass': 'Intenta bypass de errores 403'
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
		
		# Contenedor principal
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
		
		# Footer con información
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
		
		# Header SAST
		header = tk.Frame(self.main_container, bg=self.colors['bg_dark'], height=80)
		header.pack(fill=tk.X)
		header.pack_propagate(False)
		
		border = tk.Frame(header, bg=self.colors['accent'], height=2)
		border.pack(fill=tk.X)
		
		title = tk.Label(
			header,
			text="[SAST] STATIC APPLICATION SECURITY TESTING",
			font=('Consolas', 18, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['accent'],
			pady=20
		)
		title.pack()
		
		# Contenedor principal con dos paneles
		main_panel = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		main_panel.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Panel izquierdo - Configuración
		left_panel = tk.Frame(main_panel, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
		left_panel.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 5), expand=False)
		left_panel.config(width=500)
		
		# Panel derecho - Resultados
		right_panel = tk.Frame(main_panel, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
		right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
		
		# Configuración SAST (similar a la anterior pero mejorada)
		self._create_sast_config_panel(left_panel)
		
		# Panel de resultados
		self.results_frame = tk.Frame(right_panel, bg=self.colors['bg_medium'])
		self.results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		initial_msg = tk.Label(
			self.results_frame,
			text=">>> SELECT FOLDER AND CONFIGURE ANALYSIS\n>>> RESULTS WILL APPEAR HERE",
			font=('Consolas', 12),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary'],
			justify=tk.LEFT
		)
		initial_msg.pack(expand=True)
		self.results_initial_message = initial_msg
	
	def _create_sast_config_panel(self, parent):
		"""Crea el panel de configuración SAST"""
		# Título
		title = tk.Label(
			parent,
			text="[CONFIGURATION]",
			font=('Consolas', 12, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			anchor='w'
		)
		title.pack(fill=tk.X, padx=10, pady=10)
		
		# Selección de carpeta
		folder_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		folder_frame.pack(fill=tk.X, padx=10, pady=10)
		
		tk.Label(
			folder_frame,
			text="[SELECT FOLDER]",
			font=('Consolas', 10, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			anchor='w'
		).pack(fill=tk.X, pady=(0, 5))
		
		entry_frame = tk.Frame(folder_frame, bg=self.colors['bg_medium'])
		entry_frame.pack(fill=tk.X)
		
		self.folder_entry = tk.Entry(
			entry_frame,
			font=('Consolas', 10),
			bg=self.colors['bg_light'],
			fg=self.colors['accent'],
			insertbackground=self.colors['accent'],
			relief=tk.SOLID,
			bd=1
		)
		self.folder_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
		
		browse_btn = tk.Button(
			entry_frame,
			text="[BROWSE]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			padx=10,
			pady=5,
			cursor='hand2',
			command=self._browse_folder
		)
		browse_btn.pack(side=tk.RIGHT)
		
		# Nivel de análisis
		level_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		level_frame.pack(fill=tk.X, padx=10, pady=10)
		
		tk.Label(
			level_frame,
			text="[ANALYSIS LEVEL]",
			font=('Consolas', 10, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			anchor='w'
		).pack(fill=tk.X, pady=(0, 5))
		
		self.analysis_level = ttk.Combobox(
			level_frame,
			values=['basic', 'intermediate', 'advanced'],
			state='readonly',
			width=20,
			font=('Consolas', 10)
		)
		self.analysis_level.set('intermediate')
		self.analysis_level.pack(fill=tk.X)
		
		# Vulnerabilidades (scrollable)
		vuln_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		vuln_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		tk.Label(
			vuln_frame,
			text="[SELECT VULNERABILITIES]",
			font=('Consolas', 10, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['accent'],
			anchor='w'
		).pack(fill=tk.X, pady=(0, 5))
		
		# Canvas con scrollbar para vulnerabilidades
		canvas = tk.Canvas(vuln_frame, bg=self.colors['bg_light'], height=300)
		scrollbar = tk.Scrollbar(vuln_frame, orient=tk.VERTICAL, command=canvas.yview)
		scrollable_frame = tk.Frame(canvas, bg=self.colors['bg_light'])
		
		scrollable_frame.bind(
			"<Configure>",
			lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
		)
		
		canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
		canvas.configure(yscrollcommand=scrollbar.set)
		
		canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		# Checkboxes de vulnerabilidades
		self.selected_vulnerabilities = {}
		level = self.analysis_level.get()
		all_vulns = {}
		all_vulns.update(self.sast_vulnerabilities.get('basic', {}))
		if level in ('intermediate', 'advanced'):
			all_vulns.update(self.sast_vulnerabilities.get('intermediate', {}))
		if level == 'advanced':
			all_vulns.update(self.sast_vulnerabilities.get('advanced', {}))
		
		for vuln_name, description in all_vulns.items():
			var = tk.BooleanVar(value=True)
			self.selected_vulnerabilities[vuln_name] = var
			
			checkbox = tk.Checkbutton(
				scrollable_frame,
				text=f"[{vuln_name}]",
				variable=var,
				font=('Consolas', 9),
				bg=self.colors['bg_light'],
				fg=self.colors['accent'],
				selectcolor=self.colors['bg_medium'],
				anchor='w'
			)
			checkbox.pack(fill=tk.X, padx=5, pady=2)
		
		# Botones de acción
		action_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		action_frame.pack(fill=tk.X, padx=10, pady=10)
		
		select_all_btn = tk.Button(
			action_frame,
			text="[SELECT ALL]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['accent'],
			relief=tk.SOLID,
			bd=1,
			padx=10,
			pady=5,
			cursor='hand2',
			command=lambda: self._select_all_vulnerabilities(True)
		)
		select_all_btn.pack(side=tk.LEFT, padx=5)
		
		deselect_all_btn = tk.Button(
			action_frame,
			text="[DESELECT ALL]",
			font=('Consolas', 9, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['critical'],
			relief=tk.SOLID,
			bd=1,
			padx=10,
			pady=5,
			cursor='hand2',
			command=lambda: self._select_all_vulnerabilities(False)
		)
		deselect_all_btn.pack(side=tk.LEFT, padx=5)
		
		# Botón PLAY grande
		play_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		play_frame.pack(fill=tk.X, padx=10, pady=20)
		
		play_btn = tk.Button(
			play_frame,
			text=">>> EXECUTE ANALYSIS <<<",
			font=('Consolas', 16, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['accent'],
			activebackground=self.colors['bg_medium'],
			activeforeground=self.colors['accent'],
			relief=tk.SOLID,
			bd=3,
			padx=30,
			pady=20,
			cursor='hand2',
			command=self._start_sast_analysis,
			highlightbackground=self.colors['accent'],
			highlightthickness=3
		)
		play_btn.pack(fill=tk.X)
		
		# Barra de progreso (inicialmente oculta)
		self.progress_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		self.progress_bar = None
		self.progress_label = None
	
	def _show_dast_section(self):
		"""Muestra la sección de análisis DAST"""
		self.current_section = 'dast'
		
		# Limpiar contenedor
		for widget in self.main_container.winfo_children():
			widget.destroy()
		
		# Botón de retroceso
		self._show_back_button(self.main_container)
		
		# Header DAST
		header = tk.Frame(self.main_container, bg=self.colors['bg_dark'], height=80)
		header.pack(fill=tk.X)
		header.pack_propagate(False)
		
		border = tk.Frame(header, bg=self.colors['cyan'], height=2)
		border.pack(fill=tk.X)
		
		title = tk.Label(
			header,
			text="[DAST] DYNAMIC APPLICATION SECURITY TESTING",
			font=('Consolas', 18, 'bold'),
			bg=self.colors['bg_dark'],
			fg=self.colors['cyan'],
			pady=20
		)
		title.pack()
		
		# Contenedor principal
		main_panel = tk.Frame(self.main_container, bg=self.colors['bg_dark'])
		main_panel.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Panel izquierdo - Configuración
		left_panel = tk.Frame(main_panel, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
		left_panel.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 5), expand=False)
		left_panel.config(width=500)
		
		# Panel derecho - Resultados
		right_panel = tk.Frame(main_panel, bg=self.colors['bg_medium'], relief=tk.SOLID, bd=1)
		right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
		
		# Configuración DAST
		self._create_dast_config_panel(left_panel)
		
		# Panel de resultados
		self.results_frame = tk.Frame(right_panel, bg=self.colors['bg_medium'])
		self.results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		initial_msg = tk.Label(
			self.results_frame,
			text=">>> ENTER URL AND CONFIGURE ANALYSIS\n>>> RESULTS WILL APPEAR HERE",
			font=('Consolas', 12),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary'],
			justify=tk.LEFT
		)
		initial_msg.pack(expand=True)
		self.results_initial_message = initial_msg
	
	def _create_dast_config_panel(self, parent):
		"""Crea el panel de configuración DAST"""
		# Similar a SAST pero para DAST
		# Implementación similar...
		pass
	
	# Métodos auxiliares (similares a los anteriores pero adaptados)
	def _browse_folder(self):
		"""Abre diálogo para seleccionar carpeta"""
		folder = filedialog.askdirectory()
		if folder:
			self.folder_entry.delete(0, tk.END)
			self.folder_entry.insert(0, folder)
	
	def _select_all_vulnerabilities(self, select: bool):
		"""Selecciona o deselecciona todas las vulnerabilidades"""
		for var in self.selected_vulnerabilities.values():
			if isinstance(var, tk.BooleanVar):
				var.set(select)
	
	def _start_sast_analysis(self):
		"""Inicia análisis SAST"""
		folder = self.folder_entry.get().strip()
		if not folder or not Path(folder).exists():
			messagebox.showerror("Error", "Please select a valid folder")
			return
		
		level = self.analysis_level.get()
		self._show_progress_bar()
		
		thread = threading.Thread(target=self._sast_analysis_thread, args=(folder, level))
		thread.daemon = True
		thread.start()
	
	def _sast_analysis_thread(self, folder: str, level: str):
		"""Thread para análisis SAST"""
		# Implementación similar a la anterior...
		pass
	
	def _show_progress_bar(self):
		"""Muestra barra de progreso"""
		if self.progress_frame:
			if not self.progress_bar:
				self.progress_bar = ttk.Progressbar(
					self.progress_frame,
					mode='determinate',
					maximum=100
				)
				self.progress_bar.pack(fill=tk.X, padx=10, pady=5)
				
				self.progress_label = tk.Label(
					self.progress_frame,
					text=">>> INITIALIZING...",
					font=('Consolas', 9),
					bg=self.colors['bg_medium'],
					fg=self.colors['accent']
				)
				self.progress_label.pack(pady=5)
			
			self.progress_frame.pack(fill=tk.X, padx=10, pady=10)
	
	def run(self):
		"""Ejecuta la aplicación"""
		self.root.mainloop()


def main():
	"""Punto de entrada"""
	app = MainWindow()
	app.run()


if __name__ == '__main__':
	main()

