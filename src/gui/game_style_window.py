"""
Ventana principal con estilo tipo videojuego
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import threading
from typing import List, Dict, Any, Optional
from datetime import datetime

from ..config.loader import ConfigLoader
from ..sast.engine import SASTEngine
from ..dast.engine import DASTEngine
from ..database.engine import DatabaseAnalysisEngine
from ..correlation.engine import CorrelationEngine
from ..correlation.prioritizer import Prioritizer
from ..export.excel import ExcelExporter
from ..export.json import JSONExporter
from ..db.models import Database


class GameStyleWindow:
	"""Ventana principal con estilo tipo videojuego"""
	
	def __init__(self):
		"""Inicializa la ventana principal"""
		self.root = tk.Tk()
		self.root.title("🛡️ SentinelCore - Motor de Análisis de Seguridad")
		self.root.geometry("1400x900")
		self.root.configure(bg='#1a1a2e')
		
		# Colores del tema tipo videojuego
		self.colors = {
			'bg_dark': '#1a1a2e',
			'bg_medium': '#16213e',
			'bg_light': '#0f3460',
			'accent': '#e94560',
			'success': '#00d9ff',
			'warning': '#ffd700',
			'critical': '#ff1744',
			'text': '#ffffff',
			'text_secondary': '#b0bec5'
		}
		
		self.current_findings: List[Dict[str, Any]] = []
		self.scan_history: List[int] = []
		self.security_score = 100
		
		self._create_header()
		self._create_main_panels()
		self._create_info_panel()
		self._create_status_bar()
	
	def _create_header(self):
		"""Crea el header tipo videojuego"""
		header = tk.Frame(self.root, bg=self.colors['bg_medium'], height=80)
		header.pack(fill=tk.X, padx=0, pady=0)
		header.pack_propagate(False)
		
		# Título principal
		title_frame = tk.Frame(header, bg=self.colors['bg_medium'])
		title_frame.pack(side=tk.LEFT, padx=20, pady=10)
		
		title_label = tk.Label(
			title_frame,
			text="🛡️ SENTINELCORE",
			font=('Arial', 24, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['success'],
			cursor='hand2'
		)
		title_label.pack()
		title_label.bind('<Button-1>', lambda e: self._show_app_info())
		
		subtitle = tk.Label(
			title_frame,
			text="Motor de Análisis de Seguridad",
			font=('Arial', 10),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary']
		)
		subtitle.pack()
		
		# Score panel
		score_frame = tk.Frame(header, bg=self.colors['bg_light'], relief=tk.RAISED, bd=2)
		score_frame.pack(side=tk.RIGHT, padx=20, pady=10)
		
		tk.Label(
			score_frame,
			text="🔒 SCORE DE SEGURIDAD",
			font=('Arial', 10, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['text']
		).pack(padx=10, pady=5)
		
		self.score_label = tk.Label(
			score_frame,
			text="100",
			font=('Arial', 32, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['success']
		)
		self.score_label.pack(padx=10, pady=5)
		
		# Botones de acción
		action_frame = tk.Frame(header, bg=self.colors['bg_medium'])
		action_frame.pack(side=tk.RIGHT, padx=10)
		
		self._create_game_button(action_frame, "🚀 NUEVO ESCANEO", self._new_scan, self.colors['success']).pack(pady=5)
		self._create_game_button(action_frame, "⚙️ CONFIGURAR", self._configure_scan, self.colors['accent']).pack(pady=5)
	
	def _create_game_button(self, parent, text, command, color):
		"""Crea un botón estilo videojuego"""
		btn = tk.Button(
			parent,
			text=text,
			command=command,
			font=('Arial', 10, 'bold'),
			bg=color,
			fg='white',
			relief=tk.RAISED,
			bd=3,
			padx=15,
			pady=8,
			cursor='hand2',
			activebackground=self.colors['warning']
		)
		return btn
	
	def _create_main_panels(self):
		"""Crea los paneles principales"""
		main_container = tk.Frame(self.root, bg=self.colors['bg_dark'])
		main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Panel izquierdo: Configuración
		left_panel = tk.Frame(main_container, bg=self.colors['bg_medium'], relief=tk.RAISED, bd=3)
		left_panel.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 5), expand=False, ipadx=10, ipady=10)
		left_panel.config(width=350)
		
		self._create_scan_config_panel(left_panel)
		
		# Panel central: Resultados
		center_panel = tk.Frame(main_container, bg=self.colors['bg_medium'], relief=tk.RAISED, bd=3)
		center_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, ipadx=10, ipady=10)
		
		self._create_results_panel(center_panel)
		
		# Panel derecho: Información
		right_panel = tk.Frame(main_container, bg=self.colors['bg_medium'], relief=tk.RAISED, bd=3)
		right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, padx=(5, 0), expand=False, ipadx=10, ipady=10)
		right_panel.config(width=300)
		
		self._create_info_panel_content(right_panel)
	
	def _create_scan_config_panel(self, parent):
		"""Crea el panel de configuración de escaneo"""
		tk.Label(
			parent,
			text="⚡ CONFIGURACIÓN DE ESCANEO",
			font=('Arial', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['success']
		).pack(pady=(0, 15))
		
		# Objetivo
		tk.Label(parent, text="🎯 Objetivo:", font=('Arial', 10, 'bold'), bg=self.colors['bg_medium'], fg=self.colors['text']).pack(anchor=tk.W, padx=10, pady=5)
		self.target_var = tk.StringVar()
		entry = tk.Entry(parent, textvariable=self.target_var, font=('Arial', 9), width=35, bg=self.colors['bg_light'], fg=self.colors['text'], insertbackground=self.colors['text'])
		entry.pack(padx=10, pady=5, fill=tk.X)
		
		btn_browse = self._create_game_button(parent, "📁 Examinar...", self._browse_target, self.colors['accent'])
		btn_browse.pack(padx=10, pady=5, fill=tk.X)
		
		# Nivel
		tk.Label(parent, text="📊 Nivel de Análisis:", font=('Arial', 10, 'bold'), bg=self.colors['bg_medium'], fg=self.colors['text']).pack(anchor=tk.W, padx=10, pady=(15, 5))
		self.level_var = tk.StringVar(value="basic")
		level_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		level_frame.pack(fill=tk.X, padx=10, pady=5)
		
		levels = [
			("🟢 Básico", "basic", self.colors['success']),
			("🟡 Intermedio", "intermediate", self.colors['warning']),
			("🔴 Avanzado", "advanced", self.colors['critical'])
		]
		
		for text, value, color in levels:
			rb = tk.Radiobutton(
				level_frame,
				text=text,
				variable=self.level_var,
				value=value,
				font=('Arial', 9, 'bold'),
				bg=self.colors['bg_medium'],
				fg=color,
				selectcolor=self.colors['bg_light'],
				activebackground=self.colors['bg_medium'],
				activeforeground=color
			)
			rb.pack(anchor=tk.W, pady=2)
		
		# Tipo de escaneo
		tk.Label(parent, text="🔍 Tipo:", font=('Arial', 10, 'bold'), bg=self.colors['bg_medium'], fg=self.colors['text']).pack(anchor=tk.W, padx=10, pady=(15, 5))
		self.scan_type_var = tk.StringVar(value="all")
		type_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		type_frame.pack(fill=tk.X, padx=10, pady=5)
		
		types = [("🌐 Todo", "all"), ("📝 Solo SAST", "sast"), ("🌍 Solo DAST", "dast")]
		for text, value in types:
			rb = tk.Radiobutton(
				type_frame,
				text=text,
				variable=self.scan_type_var,
				value=value,
				font=('Arial', 9),
				bg=self.colors['bg_medium'],
				fg=self.colors['text_secondary'],
				selectcolor=self.colors['bg_light'],
				activebackground=self.colors['bg_medium']
			)
			rb.pack(anchor=tk.W, pady=2)
		
		# Botón iniciar
		btn_start = self._create_game_button(parent, "🚀 INICIAR ESCANEO", self._start_scan, self.colors['success'])
		btn_start.pack(padx=10, pady=20, fill=tk.X)
		
		# Barra de progreso
		self.progress_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		self.progress_frame.pack(fill=tk.X, padx=10, pady=10)
		
		self.progress_label = tk.Label(
			self.progress_frame,
			text="",
			font=('Arial', 9),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary']
		)
		self.progress_label.pack()
		
		self.progress_bar = ttk.Progressbar(
			self.progress_frame,
			mode='indeterminate',
			length=300
		)
		self.progress_bar.pack(fill=tk.X, pady=5)
	
	def _create_results_panel(self, parent):
		"""Crea el panel de resultados"""
		# Header de resultados
		header_frame = tk.Frame(parent, bg=self.colors['bg_light'], height=50)
		header_frame.pack(fill=tk.X, padx=5, pady=5)
		header_frame.pack_propagate(False)
		
		tk.Label(
			header_frame,
			text="📋 RESULTADOS DEL ESCANEO",
			font=('Arial', 14, 'bold'),
			bg=self.colors['bg_light'],
			fg=self.colors['success']
		).pack(side=tk.LEFT, padx=15, pady=10)
		
		# Estadísticas
		stats_frame = tk.Frame(header_frame, bg=self.colors['bg_light'])
		stats_frame.pack(side=tk.RIGHT, padx=15, pady=10)
		
		self.stats_labels = {}
		for severity, emoji, color in [
			('critical', '🔴', self.colors['critical']),
			('high', '🟠', '#ff6b35'),
			('medium', '🟡', self.colors['warning']),
			('low', '🔵', '#4a90e2'),
			('info', '⚪', self.colors['text_secondary'])
		]:
			frame = tk.Frame(stats_frame, bg=self.colors['bg_light'])
			frame.pack(side=tk.LEFT, padx=5)
			tk.Label(frame, text=emoji, font=('Arial', 12), bg=self.colors['bg_light']).pack()
			label = tk.Label(frame, text="0", font=('Arial', 10, 'bold'), bg=self.colors['bg_light'], fg=color)
			label.pack()
			self.stats_labels[severity] = label
		
		# Treeview de resultados
		tree_container = tk.Frame(parent, bg=self.colors['bg_medium'])
		tree_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		# Scrollbars
		v_scroll = ttk.Scrollbar(tree_container, orient=tk.VERTICAL)
		v_scroll.pack(side=tk.RIGHT, fill=tk.Y)
		
		h_scroll = ttk.Scrollbar(tree_container, orient=tk.HORIZONTAL)
		h_scroll.pack(side=tk.BOTTOM, fill=tk.X)
		
		# Treeview con estilo
		style = ttk.Style()
		style.theme_use('clam')
		style.configure("Treeview", background=self.colors['bg_light'], foreground=self.colors['text'], fieldbackground=self.colors['bg_light'])
		style.configure("Treeview.Heading", background=self.colors['bg_medium'], foreground=self.colors['success'], font=('Arial', 10, 'bold'))
		
		self.tree = ttk.Treeview(
			tree_container,
			columns=("severity", "source", "file", "line", "title"),
			show="tree headings",
			yscrollcommand=v_scroll.set,
			xscrollcommand=h_scroll.set,
			height=15
		)
		
		v_scroll.config(command=self.tree.yview)
		h_scroll.config(command=self.tree.xview)
		
		# Columnas
		self.tree.heading("#0", text="#")
		self.tree.heading("severity", text="🔴 Severidad")
		self.tree.heading("source", text="📡 Fuente")
		self.tree.heading("file", text="📁 Archivo/URL")
		self.tree.heading("line", text="📍 Línea")
		self.tree.heading("title", text="📝 Título")
		
		self.tree.column("#0", width=50)
		self.tree.column("severity", width=100)
		self.tree.column("source", width=100)
		self.tree.column("file", width=250)
		self.tree.column("line", width=60)
		self.tree.column("title", width=400)
		
		self.tree.pack(fill=tk.BOTH, expand=True)
		self.tree.bind("<Double-1>", self._show_detailed_finding)
		
		# Panel de detalles expandido
		details_frame = tk.LabelFrame(
			parent,
			text="📖 DETALLES COMPLETOS DE LA VULNERABILIDAD",
			font=('Arial', 11, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['success'],
			height=200
		)
		details_frame.pack(fill=tk.BOTH, expand=False, padx=5, pady=5)
		details_frame.pack_propagate(False)
		
		# Text widget con scroll
		text_frame = tk.Frame(details_frame, bg=self.colors['bg_medium'])
		text_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		text_scroll = tk.Scrollbar(text_frame)
		text_scroll.pack(side=tk.RIGHT, fill=tk.Y)
		
		self.details_text = tk.Text(
			text_frame,
			wrap=tk.WORD,
			font=('Consolas', 9),
			bg=self.colors['bg_light'],
			fg=self.colors['text'],
			yscrollcommand=text_scroll.set,
			insertbackground=self.colors['text']
		)
		self.details_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
		text_scroll.config(command=self.details_text.yview)
	
	def _create_info_panel_content(self, parent):
		"""Crea el contenido del panel de información"""
		tk.Label(
			parent,
			text="ℹ️ INFORMACIÓN",
			font=('Arial', 14, 'bold'),
			bg=self.colors['bg_medium'],
			fg=self.colors['success']
		).pack(pady=(0, 15))
		
		# Información sobre la app
		info_text = tk.Text(
			parent,
			wrap=tk.WORD,
			font=('Arial', 9),
			bg=self.colors['bg_light'],
			fg=self.colors['text'],
			height=20,
			relief=tk.FLAT,
			padx=10,
			pady=10
		)
		info_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		app_info = """
🛡️ SENTINELCORE v1.0

📊 CAPACIDADES:
• Análisis Estático (SAST)
• Análisis Dinámico (DAST)
• Análisis de Base de Datos
• Correlación Inteligente

🌐 LENGUAJES SOPORTADOS:
Python, JavaScript, Java,
C/C++, Go, PHP, Ruby, C#

🎮 NIVELES DE ANÁLISIS:
🟢 Básico: Rápido, patrones simples
🟡 Intermedio: Análisis profundo
🔴 Avanzado: Exhaustivo completo

💡 TIPS:
• Usa nivel básico para escaneos rápidos
• Intermedio para auditorías regulares
• Avanzado para análisis pre-producción

🔒 SEGURIDAD:
Solo analiza código propio
o con autorización explícita
		"""
		
		info_text.insert(1.0, app_info)
		info_text.config(state=tk.DISABLED)
		
		# Botones de acción rápida
		action_frame = tk.Frame(parent, bg=self.colors['bg_medium'])
		action_frame.pack(fill=tk.X, padx=5, pady=10)
		
		self._create_game_button(action_frame, "📤 Exportar", self._export_results, self.colors['accent']).pack(fill=tk.X, pady=2)
		self._create_game_button(action_frame, "📊 Comparar", self._compare_scans, self.colors['warning']).pack(fill=tk.X, pady=2)
		self._create_game_button(action_frame, "❓ Ayuda", self._show_help, self.colors['success']).pack(fill=tk.X, pady=2)
	
	def _create_info_panel(self):
		"""Placeholder para compatibilidad"""
		pass
	
	def _create_status_bar(self):
		"""Crea la barra de estado"""
		status_frame = tk.Frame(self.root, bg=self.colors['bg_medium'], height=30)
		status_frame.pack(side=tk.BOTTOM, fill=tk.X)
		status_frame.pack_propagate(False)
		
		self.status_var = tk.StringVar(value="✅ Listo para escanear")
		status_label = tk.Label(
			status_frame,
			textvariable=self.status_var,
			font=('Arial', 9),
			bg=self.colors['bg_medium'],
			fg=self.colors['text'],
			anchor=tk.W
		)
		status_label.pack(side=tk.LEFT, padx=10, pady=5)
		
		# Tiempo
		self.time_label = tk.Label(
			status_frame,
			text="",
			font=('Arial', 9),
			bg=self.colors['bg_medium'],
			fg=self.colors['text_secondary']
		)
		self.time_label.pack(side=tk.RIGHT, padx=10, pady=5)
		self._update_time()
	
	def _update_time(self):
		"""Actualiza el tiempo en la barra de estado"""
		current_time = datetime.now().strftime("%H:%M:%S")
		self.time_label.config(text=f"🕐 {current_time}")
		self.root.after(1000, self._update_time)
	
	def _browse_target(self):
		"""Abre diálogo para seleccionar directorio"""
		path = filedialog.askdirectory(title="Seleccionar directorio a analizar")
		if path:
			self.target_var.set(path)
	
	def _new_scan(self):
		"""Inicia un nuevo escaneo"""
		self.target_var.set("")
		self.level_var.set("basic")
		self.scan_type_var.set("all")
		self.current_findings = []
		self.security_score = 100
		self._update_score()
		self._clear_results()
		self.status_var.set("✅ Listo para nuevo escaneo")
	
	def _configure_scan(self):
		"""Abre configuración"""
		messagebox.showinfo("Configuración", "Panel de configuración avanzada\n(Próximamente)")
	
	def _start_scan(self):
		"""Inicia el escaneo"""
		target = self.target_var.get().strip()
		if not target:
			messagebox.showwarning("⚠️ Advertencia", "Por favor, especifica un objetivo para analizar")
			return
		
		self.status_var.set("🔄 Escaneando...")
		self.progress_bar.start()
		self.progress_label.config(text="Analizando código...")
		
		thread = threading.Thread(target=self._run_scan, args=(target,), daemon=True)
		thread.start()
	
	def _run_scan(self, target: str):
		"""Ejecuta el escaneo en hilo separado"""
		try:
			all_findings = []
			level = self.level_var.get()
			scan_type = self.scan_type_var.get()
			
			# SAST
			if scan_type in ("all", "sast"):
				if Path(target).is_dir() or Path(target).is_file():
					sast_engine = SASTEngine(analysis_level=level, parallel=True)
					if Path(target).is_dir():
						findings = sast_engine.analyze_directory(target)
					else:
						findings = sast_engine.analyze_file(target)
					all_findings.extend(findings)
			
			# DAST
			if scan_type in ("all", "dast"):
				if target.startswith('http://') or target.startswith('https://'):
					dast_engine = DASTEngine(analysis_level=level)
					findings = dast_engine.analyze(target)
					all_findings.extend(findings)
			
			# Database
			if scan_type in ("all", "sast") and Path(target).is_dir():
				db_engine = DatabaseAnalysisEngine()
				findings = db_engine.analyze_directory(target)
				all_findings.extend(findings)
			
			# Correlación
			if len(all_findings) > 0:
				sast_findings = [f for f in all_findings if f.get('source') != 'DAST']
				dast_findings = [f for f in all_findings if f.get('source') == 'DAST']
				
				correlation_engine = CorrelationEngine()
				correlated_findings = correlation_engine.correlate(sast_findings, dast_findings)
				
				prioritizer = Prioritizer()
				all_findings = prioritizer.prioritize(correlated_findings)
			
			# Guardar
			db = Database()
			scan_id = db.save_scan(target, level, all_findings)
			self.scan_history.append(scan_id)
			
			# Calcular score
			self._calculate_security_score(all_findings)
			
			self.root.after(0, self._scan_complete, all_findings, scan_id)
			
		except Exception as e:
			self.root.after(0, self._scan_error, str(e))
	
	def _calculate_security_score(self, findings: List[Dict[str, Any]]):
		"""Calcula el score de seguridad"""
		score = 100
		penalties = {
			'critical': 20,
			'high': 10,
			'medium': 5,
			'low': 2,
			'info': 1
		}
		
		for finding in findings:
			severity = finding.get('severity', 'info').lower()
			score -= penalties.get(severity, 0)
		
		self.security_score = max(0, score)
	
	def _update_score(self):
		"""Actualiza el display del score"""
		color = self.colors['success']
		if self.security_score < 50:
			color = self.colors['critical']
		elif self.security_score < 75:
			color = self.colors['warning']
		
		self.score_label.config(text=str(self.security_score), fg=color)
	
	def _scan_complete(self, findings: List[Dict[str, Any]], scan_id: int):
		"""Actualiza UI cuando completa"""
		self.progress_bar.stop()
		self.progress_label.config(text="")
		self.current_findings = findings
		self._display_results(findings)
		self._update_score()
		self.status_var.set(f"✅ Escaneo completado: {len(findings)} hallazgos (ID: {scan_id})")
		messagebox.showinfo("🎉 Escaneo Completado", f"Se encontraron {len(findings)} vulnerabilidades\n\nScore de Seguridad: {self.security_score}/100")
	
	def _scan_error(self, error_msg: str):
		"""Maneja errores"""
		self.progress_bar.stop()
		self.progress_label.config(text="")
		self.status_var.set("❌ Error en escaneo")
		messagebox.showerror("❌ Error", f"Error durante el escaneo:\n{error_msg}")
	
	def _display_results(self, findings: List[Dict[str, Any]]):
		"""Muestra resultados en el treeview"""
		# Limpiar
		for item in self.tree.get_children():
			self.tree.delete(item)
		
		# Estadísticas
		stats = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
		for finding in findings:
			severity = finding.get('severity', 'info').lower()
			stats[severity] = stats.get(severity, 0) + 1
		
		for severity, label in self.stats_labels.items():
			label.config(text=str(stats.get(severity, 0)))
		
		# Agregar hallazgos
		for idx, finding in enumerate(findings, 1):
			severity = finding.get('severity', 'info').upper()
			source = finding.get('source', 'UNKNOWN')
			file_path = finding.get('file_path', finding.get('url', 'N/A'))
			line = finding.get('line', 'N/A')
			title = finding.get('title', 'Sin título')
			
			# Emoji según severidad
			emoji_map = {
				'CRITICAL': '🔴',
				'HIGH': '🟠',
				'MEDIUM': '🟡',
				'LOW': '🔵',
				'INFO': '⚪'
			}
			emoji = emoji_map.get(severity, '⚪')
			
			tags = [severity.lower()]
			
			self.tree.insert(
				"",
				tk.END,
				text=f"{emoji} {idx}",
				values=(severity, source, file_path, line, title),
				tags=tags
			)
		
		# Colores
		self.tree.tag_configure("critical", background='#ff1744', foreground='white')
		self.tree.tag_configure("high", background='#ff6b35', foreground='white')
		self.tree.tag_configure("medium", background='#ffd700', foreground='black')
		self.tree.tag_configure("low", background='#4a90e2', foreground='white')
		self.tree.tag_configure("info", background='#b0bec5', foreground='black')
	
	def _show_detailed_finding(self, event):
		"""Muestra detalles completos de la vulnerabilidad"""
		selection = self.tree.selection()
		if not selection:
			return
		
		item = self.tree.item(selection[0])
		text = item['text']
		idx = int(''.join(filter(str.isdigit, text))) - 1
		
		if 0 <= idx < len(self.current_findings):
			finding = self.current_findings[idx]
			
			details = f"""
╔══════════════════════════════════════════════════════════════╗
║  🛡️ DETALLES COMPLETOS DE LA VULNERABILIDAD                 ║
╚══════════════════════════════════════════════════════════════╝

📋 TÍTULO: {finding.get('title', 'N/A')}

🔴 SEVERIDAD: {finding.get('severity', 'N/A').upper()}
📡 FUENTE: {finding.get('source', 'N/A')}
🔍 DETECTOR: {finding.get('detector', 'N/A')}

📝 DESCRIPCIÓN:
{finding.get('description', 'N/A')}

💡 RECOMENDACIÓN:
{finding.get('recommendation', 'N/A')}

📁 UBICACIÓN:
"""
			if finding.get('file_path'):
				details += f"Archivo: {finding.get('file_path')}\n"
			if finding.get('url'):
				details += f"URL: {finding.get('url')}\n"
			if finding.get('line'):
				details += f"Línea: {finding.get('line')}\n"
				if finding.get('col'):
					details += f"Columna: {finding.get('col')}\n"
			
			if finding.get('code_snippet'):
				details += f"\n💻 CÓDIGO:\n{finding.get('code_snippet')}\n"
			
			self.details_text.delete(1.0, tk.END)
			self.details_text.insert(1.0, details)
	
	def _clear_results(self):
		"""Limpia resultados"""
		for item in self.tree.get_children():
			self.tree.delete(item)
		self.details_text.delete(1.0, tk.END)
		for label in self.stats_labels.values():
			label.config(text="0")
	
	def _export_results(self):
		"""Exporta resultados"""
		if not self.current_findings:
			messagebox.showwarning("⚠️", "No hay resultados para exportar")
			return
		
		output_dir = filedialog.askdirectory(title="Seleccionar directorio de salida")
		if output_dir:
			try:
				excel_exporter = ExcelExporter()
				excel_path = Path(output_dir) / "report.xlsx"
				if excel_exporter.export(self.current_findings, str(excel_path)):
					messagebox.showinfo("✅", f"Exportado a:\n{excel_path}")
			except Exception as e:
				messagebox.showerror("❌", f"Error: {str(e)}")
	
	def _compare_scans(self):
		"""Compara escaneos"""
		if len(self.scan_history) < 2:
			messagebox.showwarning("⚠️", "Se necesitan al menos 2 escaneos")
			return
		messagebox.showinfo("📊", "Comparación de escaneos\n(Próximamente)")
	
	def _show_help(self):
		"""Muestra ayuda"""
		help_text = """
🛡️ SENTINELCORE - AYUDA

📖 CÓMO USAR:
1. Selecciona el directorio o URL a analizar
2. Elige el nivel de análisis
3. Haz clic en "INICIAR ESCANEO"
4. Revisa los resultados y detalles

🎮 NIVELES:
• Básico: Rápido, detecta problemas comunes
• Intermedio: Análisis profundo, OWASP Top 10
• Avanzado: Análisis exhaustivo completo

📊 SCORE DE SEGURIDAD:
• 100-75: Excelente
• 74-50: Bueno
• 49-0: Necesita atención

💡 TIPS:
• Doble clic en un hallazgo para ver detalles
• Exporta resultados para análisis posterior
• Compara escaneos para ver mejoras
		"""
		messagebox.showinfo("❓ Ayuda", help_text)
	
	def _show_app_info(self):
		"""Muestra información de la app"""
		info = """
🛡️ SENTINELCORE v1.0

Motor de Análisis de Seguridad
que combina SAST y DAST

Desarrollado con Python
Inspirado en SonarQube y OWASP ZAP

© 2024 SentinelCore Team
		"""
		messagebox.showinfo("ℹ️ Acerca de", info)
	
	def run(self):
		"""Ejecuta la aplicación"""
		self.root.mainloop()


def main():
	"""Punto de entrada"""
	app = GameStyleWindow()
	app.run()


if __name__ == '__main__':
	main()

