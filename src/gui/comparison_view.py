"""
Vista de comparación de escaneos
"""
import tkinter as tk
from tkinter import ttk, messagebox
from typing import List
from ..db.models import Database


class ComparisonView:
	"""Vista para comparar múltiples escaneos"""
	
	def __init__(self, parent, scan_history: List[int]):
		"""
		Inicializa la vista de comparación
		
		Args:
			parent: Ventana padre
			scan_history: Lista de IDs de escaneos
		"""
		self.parent = parent
		self.scan_history = scan_history
		self.db = Database()
		
		self.window = tk.Toplevel(parent)
		self.window.title("Comparar Escaneos")
		self.window.geometry("800x600")
		self.window.transient(parent)
		
		self._create_widgets()
	
	def _create_widgets(self):
		"""Crea los widgets de la vista"""
		# Frame de selección
		select_frame = ttk.LabelFrame(self.window, text="Seleccionar Escaneos")
		select_frame.pack(fill=tk.X, padx=10, pady=10)
		
		ttk.Label(select_frame, text="Escaneo 1:").grid(row=0, column=0, padx=5, pady=5)
		self.scan1_var = tk.StringVar()
		scan1_combo = ttk.Combobox(select_frame, textvariable=self.scan1_var,
		                          values=[f"Escaneo {sid}" for sid in self.scan_history],
		                          state="readonly", width=30)
		scan1_combo.grid(row=0, column=1, padx=5, pady=5)
		
		ttk.Label(select_frame, text="Escaneo 2:").grid(row=1, column=0, padx=5, pady=5)
		self.scan2_var = tk.StringVar()
		scan2_combo = ttk.Combobox(select_frame, textvariable=self.scan2_var,
		                          values=[f"Escaneo {sid}" for sid in self.scan_history],
		                          state="readonly", width=30)
		scan2_combo.grid(row=1, column=1, padx=5, pady=5)
		
		ttk.Button(select_frame, text="Comparar", command=self._compare).grid(row=2, column=0, columnspan=2, pady=10)
		
		# Frame de resultados
		result_frame = ttk.LabelFrame(self.window, text="Resultados de Comparación")
		result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
		
		# Text widget para mostrar comparación
		self.result_text = tk.Text(result_frame, wrap=tk.WORD)
		self.result_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		scrollbar = ttk.Scrollbar(result_frame, orient=tk.VERTICAL, command=self.result_text.yview)
		scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		self.result_text.config(yscrollcommand=scrollbar.set)
	
	def _compare(self):
		"""Compara los dos escaneos seleccionados"""
		scan1_text = self.scan1_var.get()
		scan2_text = self.scan2_var.get()
		
		if not scan1_text or not scan2_text:
			messagebox.showwarning("Advertencia", "Por favor selecciona ambos escaneos")
			return
		
		try:
			# Extraer IDs
			scan1_id = int(scan1_text.split()[-1])
			scan2_id = int(scan2_text.split()[-1])
			
			# Obtener escaneos
			scan1 = self.db.get_scan(scan1_id)
			scan2 = self.db.get_scan(scan2_id)
			
			if not scan1 or not scan2:
				messagebox.showerror("Error", "No se pudieron cargar los escaneos")
				return
			
			# Realizar comparación
			comparison = self.db.compare_scans(scan1_id, scan2_id)
			
			# Mostrar resultados
			result = f"Comparación entre Escaneo {scan1_id} y Escaneo {scan2_id}\n"
			result += "=" * 60 + "\n\n"
			
			result += f"Escaneo 1: {scan1.get('total_findings', 0)} hallazgos\n"
			result += f"Escaneo 2: {scan2.get('total_findings', 0)} hallazgos\n\n"
			
			if comparison:
				result += f"Nuevos hallazgos: {comparison.get('new_findings', 0)}\n"
				result += f"Hallazgos resueltos: {comparison.get('resolved_findings', 0)}\n"
				result += f"Hallazgos persistentes: {comparison.get('persistent_findings', 0)}\n"
			
			self.result_text.delete(1.0, tk.END)
			self.result_text.insert(1.0, result)
			
		except Exception as e:
			messagebox.showerror("Error", f"Error al comparar: {str(e)}")

