"""
Ventana principal de la GUI
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import threading
from typing import List, Dict, Any, Optional

from ..config.loader import ConfigLoader
from ..sast.engine import SASTEngine
from ..dast.engine import DASTEngine
from ..database.engine import DatabaseAnalysisEngine
from ..correlation.engine import CorrelationEngine
from ..correlation.prioritizer import Prioritizer
from ..export.excel import ExcelExporter
from ..export.json import JSONExporter
from ..db.models import Database
from .scan_config import ScanConfigDialog
from .results_view import ResultsView
from .comparison_view import ComparisonView


class MainWindow:
	"""Ventana principal de SentinelCore"""
	
	def __init__(self):
		"""Inicializa la ventana principal"""
		self.root = tk.Tk()
		self.root.title("SentinelCore - Motor de Análisis de Seguridad")
		self.root.geometry("1000x700")
		
		self.current_findings: List[Dict[str, Any]] = []
		self.scan_history: List[int] = []
		
		self._create_menu()
		self._create_toolbar()
		self._create_main_content()
		self._create_status_bar()
	
	def _create_menu(self):
		"""Crea el menú principal"""
		menubar = tk.Menu(self.root)
		self.root.config(menu=menubar)
		
		# Menú Archivo
		file_menu = tk.Menu(menubar, tearoff=0)
		menubar.add_cascade(label="Archivo", menu=file_menu)
		file_menu.add_command(label="Nuevo Escaneo", command=self._new_scan)
		file_menu.add_command(label="Cargar Configuración", command=self._load_config)
		file_menu.add_separator()
		file_menu.add_command(label="Exportar Resultados", command=self._export_results)
		file_menu.add_separator()
		file_menu.add_command(label="Salir", command=self.root.quit)
		
		# Menú Ver
		view_menu = tk.Menu(menubar, tearoff=0)
		menubar.add_cascade(label="Ver", menu=view_menu)
		view_menu.add_command(label="Comparar Escaneos", command=self._compare_scans)
		view_menu.add_command(label="Historial", command=self._show_history)
		
		# Menú Ayuda
		help_menu = tk.Menu(menubar, tearoff=0)
		menubar.add_cascade(label="Ayuda", menu=help_menu)
		help_menu.add_command(label="Acerca de", command=self._show_about)
	
	def _create_toolbar(self):
		"""Crea la barra de herramientas"""
		toolbar = ttk.Frame(self.root)
		toolbar.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
		
		ttk.Button(toolbar, text="Nuevo Escaneo", command=self._new_scan).pack(side=tk.LEFT, padx=2)
		ttk.Button(toolbar, text="Configurar", command=self._configure_scan).pack(side=tk.LEFT, padx=2)
		ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)
		ttk.Button(toolbar, text="Exportar", command=self._export_results).pack(side=tk.LEFT, padx=2)
	
	def _create_main_content(self):
		"""Crea el contenido principal"""
		# Frame principal con paneles
		main_paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
		main_paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		# Panel izquierdo: Configuración y controles
		left_frame = ttk.Frame(main_paned)
		main_paned.add(left_frame, weight=1)
		
		# Configuración de escaneo
		config_frame = ttk.LabelFrame(left_frame, text="Configuración de Escaneo")
		config_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		ttk.Label(config_frame, text="Objetivo:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)
		self.target_var = tk.StringVar()
		ttk.Entry(config_frame, textvariable=self.target_var, width=40).grid(row=0, column=1, padx=5, pady=5)
		ttk.Button(config_frame, text="Examinar...", command=self._browse_target).grid(row=0, column=2, padx=5, pady=5)
		
		ttk.Label(config_frame, text="Nivel:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)
		self.level_var = tk.StringVar(value="basic")
		level_combo = ttk.Combobox(config_frame, textvariable=self.level_var, 
		                          values=["basic", "intermediate", "advanced"], state="readonly", width=37)
		level_combo.grid(row=1, column=1, columnspan=2, padx=5, pady=5)
		
		ttk.Label(config_frame, text="Tipo:").grid(row=2, column=0, sticky=tk.W, padx=5, pady=5)
		self.scan_type_var = tk.StringVar(value="all")
		ttk.Radiobutton(config_frame, text="Todo", variable=self.scan_type_var, value="all").grid(row=2, column=1, sticky=tk.W, padx=5)
		ttk.Radiobutton(config_frame, text="Solo SAST", variable=self.scan_type_var, value="sast").grid(row=2, column=2, sticky=tk.W, padx=5)
		ttk.Radiobutton(config_frame, text="Solo DAST", variable=self.scan_type_var, value="dast").grid(row=3, column=1, sticky=tk.W, padx=5)
		
		ttk.Button(config_frame, text="Iniciar Escaneo", command=self._start_scan).grid(row=4, column=0, columnspan=3, pady=10)
		
		# Panel derecho: Resultados
		right_frame = ttk.Frame(main_paned)
		main_paned.add(right_frame, weight=2)
		
		self.results_view = ResultsView(right_frame)
		self.results_view.pack(fill=tk.BOTH, expand=True)
	
	def _create_status_bar(self):
		"""Crea la barra de estado"""
		self.status_var = tk.StringVar(value="Listo")
		status_bar = ttk.Label(self.root, textvariable=self.status_var, relief=tk.SUNKEN)
		status_bar.pack(side=tk.BOTTOM, fill=tk.X)
	
	def _browse_target(self):
		"""Abre diálogo para seleccionar directorio o archivo"""
		path = filedialog.askdirectory(title="Seleccionar directorio a analizar")
		if path:
			self.target_var.set(path)
	
	def _new_scan(self):
		"""Inicia un nuevo escaneo"""
		self.target_var.set("")
		self.level_var.set("basic")
		self.scan_type_var.set("all")
		self.current_findings = []
		self.results_view.clear_results()
		self.status_var.set("Listo para nuevo escaneo")
	
	def _configure_scan(self):
		"""Abre diálogo de configuración"""
		dialog = ScanConfigDialog(self.root)
		if dialog.result:
			# Aquí se podría aplicar la configuración
			messagebox.showinfo("Configuración", "Configuración guardada")
	
	def _load_config(self):
		"""Carga un archivo de configuración"""
		config_file = filedialog.askopenfilename(
			title="Cargar configuración",
			filetypes=[("YAML files", "*.yaml *.yml"), ("All files", "*.*")]
		)
		if config_file:
			try:
				loader = ConfigLoader(config_file)
				config = loader.load()
				# Aplicar configuración
				if 'analysis_level' in config:
					self.level_var.set(config['analysis_level'])
				messagebox.showinfo("Configuración", "Configuración cargada exitosamente")
			except Exception as e:
				messagebox.showerror("Error", f"Error al cargar configuración: {str(e)}")
	
	def _start_scan(self):
		"""Inicia el escaneo en un hilo separado"""
		target = self.target_var.get().strip()
		if not target:
			messagebox.showwarning("Advertencia", "Por favor, especifica un objetivo para analizar")
			return
		
		# Deshabilitar controles durante el escaneo
		self.status_var.set("Escaneando...")
		
		# Ejecutar en hilo separado para no bloquear la UI
		thread = threading.Thread(target=self._run_scan, args=(target,), daemon=True)
		thread.start()
	
	def _run_scan(self, target: str):
		"""Ejecuta el escaneo (en hilo separado)"""
		try:
			all_findings = []
			level = self.level_var.get()
			scan_type = self.scan_type_var.get()
			
			# Análisis SAST
			if scan_type in ("all", "sast"):
				if Path(target).is_dir() or Path(target).is_file():
					sast_engine = SASTEngine(analysis_level=level, parallel=True)
					if Path(target).is_dir():
						findings = sast_engine.analyze_directory(target)
					else:
						findings = sast_engine.analyze_file(target)
					all_findings.extend(findings)
			
			# Análisis DAST
			if scan_type in ("all", "dast"):
				if target.startswith('http://') or target.startswith('https://'):
					dast_engine = DASTEngine(analysis_level=level)
					findings = dast_engine.analyze(target)
					all_findings.extend(findings)
			
			# Análisis de base de datos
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
			
			# Guardar en base de datos
			db = Database()
			scan_id = db.save_scan(target, level, all_findings)
			self.scan_history.append(scan_id)
			
			# Actualizar UI en el hilo principal
			self.root.after(0, self._scan_complete, all_findings, scan_id)
			
		except Exception as e:
			self.root.after(0, self._scan_error, str(e))
	
	def _scan_complete(self, findings: List[Dict[str, Any]], scan_id: int):
		"""Actualiza la UI cuando el escaneo completa"""
		self.current_findings = findings
		self.results_view.display_results(findings)
		self.status_var.set(f"Escaneo completado: {len(findings)} hallazgos encontrados (ID: {scan_id})")
		messagebox.showinfo("Escaneo Completado", f"Se encontraron {len(findings)} vulnerabilidades")
	
	def _scan_error(self, error_msg: str):
		"""Maneja errores del escaneo"""
		self.status_var.set("Error en escaneo")
		messagebox.showerror("Error", f"Error durante el escaneo: {error_msg}")
	
	def _export_results(self):
		"""Exporta los resultados"""
		if not self.current_findings:
			messagebox.showwarning("Advertencia", "No hay resultados para exportar")
			return
		
		output_dir = filedialog.askdirectory(title="Seleccionar directorio de salida")
		if output_dir:
			try:
				excel_exporter = ExcelExporter()
				excel_path = Path(output_dir) / "report.xlsx"
				if excel_exporter.export(self.current_findings, str(excel_path)):
					messagebox.showinfo("Exportación", f"Resultados exportados a {excel_path}")
				
				json_exporter = JSONExporter()
				json_path = Path(output_dir) / "report.json"
				if json_exporter.export(self.current_findings, str(json_path)):
					messagebox.showinfo("Exportación", f"Resultados exportados a {json_path}")
			except Exception as e:
				messagebox.showerror("Error", f"Error al exportar: {str(e)}")
	
	def _compare_scans(self):
		"""Abre ventana de comparación de escaneos"""
		if len(self.scan_history) < 2:
			messagebox.showwarning("Advertencia", "Se necesitan al menos 2 escaneos para comparar")
			return
		
		ComparisonView(self.root, self.scan_history)
	
	def _show_history(self):
		"""Muestra el historial de escaneos"""
		db = Database()
		# Implementar vista de historial
		messagebox.showinfo("Historial", f"Total de escaneos: {len(self.scan_history)}")
	
	def _show_about(self):
		"""Muestra información sobre la aplicación"""
		messagebox.showinfo(
			"Acerca de SentinelCore",
			"SentinelCore - Motor de Análisis de Seguridad\n\n"
			"Versión 1.0\n\n"
			"Herramienta de análisis de seguridad que combina\n"
			"análisis estático (SAST) y dinámico (DAST)."
		)
	
	def run(self):
		"""Ejecuta la aplicación"""
		self.root.mainloop()


def main():
	"""Punto de entrada para la GUI"""
	app = MainWindow()
	app.run()


if __name__ == '__main__':
	main()

