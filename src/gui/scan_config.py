"""
Diálogo de configuración de escaneo
"""
import tkinter as tk
from tkinter import ttk
from typing import Optional, Dict, Any


class ScanConfigDialog:
	"""Diálogo de configuración avanzada de escaneo"""
	
	def __init__(self, parent):
		"""
		Inicializa el diálogo
		
		Args:
			parent: Ventana padre
		"""
		self.parent = parent
		self.result: Optional[Dict[str, Any]] = None
		
		self.dialog = tk.Toplevel(parent)
		self.dialog.title("Configuración de Escaneo")
		self.dialog.geometry("500x400")
		self.dialog.transient(parent)
		self.dialog.grab_set()
		
		self._create_widgets()
		
		# Centrar ventana
		self.dialog.update_idletasks()
		x = (self.dialog.winfo_screenwidth() // 2) - (self.dialog.winfo_width() // 2)
		y = (self.dialog.winfo_screenheight() // 2) - (self.dialog.winfo_height() // 2)
		self.dialog.geometry(f"+{x}+{y}")
		
		# Esperar a que se cierre
		self.dialog.wait_window()
	
	def _create_widgets(self):
		"""Crea los widgets del diálogo"""
		notebook = ttk.Notebook(self.dialog)
		notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Pestaña SAST
		sast_frame = ttk.Frame(notebook)
		notebook.add(sast_frame, text="SAST")
		self._create_sast_tab(sast_frame)
		
		# Pestaña DAST
		dast_frame = ttk.Frame(notebook)
		notebook.add(dast_frame, text="DAST")
		self._create_dast_tab(dast_frame)
		
		# Pestaña Base de Datos
		db_frame = ttk.Frame(notebook)
		notebook.add(db_frame, text="Base de Datos")
		self._create_db_tab(db_frame)
		
		# Botones
		button_frame = ttk.Frame(self.dialog)
		button_frame.pack(fill=tk.X, padx=10, pady=10)
		
		ttk.Button(button_frame, text="Guardar", command=self._save).pack(side=tk.RIGHT, padx=5)
		ttk.Button(button_frame, text="Cancelar", command=self._cancel).pack(side=tk.RIGHT, padx=5)
	
	def _create_sast_tab(self, parent):
		"""Crea la pestaña de configuración SAST"""
		ttk.Label(parent, text="Lenguajes a analizar:").pack(anchor=tk.W, padx=10, pady=5)
		
		self.sast_languages = {}
		languages = ['python', 'javascript', 'java', 'cpp', 'go', 'php', 'ruby', 'csharp']
		
		for lang in languages:
			var = tk.BooleanVar(value=True)
			ttk.Checkbutton(parent, text=lang, variable=var).pack(anchor=tk.W, padx=20, pady=2)
			self.sast_languages[lang] = var
		
		ttk.Label(parent, text="Opciones:").pack(anchor=tk.W, padx=10, pady=(10, 5))
		self.sast_parallel = tk.BooleanVar(value=True)
		ttk.Checkbutton(parent, text="Procesamiento paralelo", variable=self.sast_parallel).pack(anchor=tk.W, padx=20, pady=2)
	
	def _create_dast_tab(self, parent):
		"""Crea la pestaña de configuración DAST"""
		ttk.Label(parent, text="Timeout (segundos):").pack(anchor=tk.W, padx=10, pady=5)
		self.dast_timeout = tk.IntVar(value=30)
		ttk.Spinbox(parent, from_=5, to=300, textvariable=self.dast_timeout, width=10).pack(anchor=tk.W, padx=20, pady=5)
		
		ttk.Label(parent, text="Profundidad máxima:").pack(anchor=tk.W, padx=10, pady=5)
		self.dast_depth = tk.IntVar(value=5)
		ttk.Spinbox(parent, from_=1, to=20, textvariable=self.dast_depth, width=10).pack(anchor=tk.W, padx=20, pady=5)
	
	def _create_db_tab(self, parent):
		"""Crea la pestaña de configuración de Base de Datos"""
		self.db_check_connections = tk.BooleanVar(value=True)
		ttk.Checkbutton(parent, text="Verificar conexiones inseguras", variable=self.db_check_connections).pack(anchor=tk.W, padx=10, pady=5)
		
		self.db_test_injection = tk.BooleanVar(value=True)
		ttk.Checkbutton(parent, text="Probar inyección SQL/NoSQL", variable=self.db_test_injection).pack(anchor=tk.W, padx=10, pady=5)
		
		self.db_analyze_config = tk.BooleanVar(value=True)
		ttk.Checkbutton(parent, text="Analizar configuración", variable=self.db_analyze_config).pack(anchor=tk.W, padx=10, pady=5)
	
	def _save(self):
		"""Guarda la configuración"""
		self.result = {
			'sast': {
				'languages': [lang for lang, var in self.sast_languages.items() if var.get()],
				'parallel': self.sast_parallel.get()
			},
			'dast': {
				'timeout': self.dast_timeout.get(),
				'max_depth': self.dast_depth.get()
			},
			'database_analysis': {
				'check_connections': self.db_check_connections.get(),
				'test_injection': self.db_test_injection.get(),
				'analyze_config': self.db_analyze_config.get()
			}
		}
		self.dialog.destroy()
	
	def _cancel(self):
		"""Cancela el diálogo"""
		self.dialog.destroy()

