"""
Vista de resultados del escaneo
"""
import tkinter as tk
from tkinter import ttk
from typing import List, Dict, Any


class ResultsView(ttk.Frame):
	"""Vista de resultados de vulnerabilidades"""
	
	def __init__(self, parent):
		"""
		Inicializa la vista de resultados
		
		Args:
			parent: Widget padre
		"""
		super().__init__(parent)
		self.findings: List[Dict[str, Any]] = []
		
		self._create_widgets()
	
	def _create_widgets(self):
		"""Crea los widgets de la vista"""
		# Frame de filtros
		filter_frame = ttk.Frame(self)
		filter_frame.pack(fill=tk.X, padx=5, pady=5)
		
		ttk.Label(filter_frame, text="Filtrar por severidad:").pack(side=tk.LEFT, padx=5)
		self.severity_filter = tk.StringVar(value="all")
		ttk.Combobox(filter_frame, textvariable=self.severity_filter,
		            values=["all", "critical", "high", "medium", "low", "info"],
		            state="readonly", width=15).pack(side=tk.LEFT, padx=5)
		
		ttk.Label(filter_frame, text="Fuente:").pack(side=tk.LEFT, padx=5)
		self.source_filter = tk.StringVar(value="all")
		ttk.Combobox(filter_frame, textvariable=self.source_filter,
		            values=["all", "SAST", "DAST", "CORRELATED"],
		            state="readonly", width=15).pack(side=tk.LEFT, padx=5)
		
		ttk.Button(filter_frame, text="Aplicar Filtros", command=self._apply_filters).pack(side=tk.LEFT, padx=5)
		
		# Treeview para resultados
		tree_frame = ttk.Frame(self)
		tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
		
		# Scrollbars
		v_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL)
		v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
		
		h_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL)
		h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
		
		# Treeview
		self.tree = ttk.Treeview(
			tree_frame,
			columns=("severity", "source", "file", "line", "title"),
			show="tree headings",
			yscrollcommand=v_scrollbar.set,
			xscrollcommand=h_scrollbar.set
		)
		
		v_scrollbar.config(command=self.tree.yview)
		h_scrollbar.config(command=self.tree.xview)
		
		# Configurar columnas
		self.tree.heading("#0", text="#")
		self.tree.heading("severity", text="Severidad")
		self.tree.heading("source", text="Fuente")
		self.tree.heading("file", text="Archivo/URL")
		self.tree.heading("line", text="Línea")
		self.tree.heading("title", text="Título")
		
		self.tree.column("#0", width=50)
		self.tree.column("severity", width=100)
		self.tree.column("source", width=100)
		self.tree.column("file", width=200)
		self.tree.column("line", width=60)
		self.tree.column("title", width=300)
		
		self.tree.pack(fill=tk.BOTH, expand=True)
		
		# Bind para mostrar detalles
		self.tree.bind("<Double-1>", self._show_details)
		
		# Frame de detalles
		details_frame = ttk.LabelFrame(self, text="Detalles")
		details_frame.pack(fill=tk.BOTH, expand=False, padx=5, pady=5)
		
		self.details_text = tk.Text(details_frame, height=5, wrap=tk.WORD)
		self.details_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
	
	def display_results(self, findings: List[Dict[str, Any]]):
		"""
		Muestra los resultados en el treeview
		
		Args:
			findings: Lista de hallazgos
		"""
		self.findings = findings
		self._refresh_tree()
	
	def _refresh_tree(self):
		"""Refresca el treeview con los hallazgos"""
		# Limpiar treeview
		for item in self.tree.get_children():
			self.tree.delete(item)
		
		# Agregar hallazgos
		for idx, finding in enumerate(self.findings, 1):
			severity = finding.get('severity', 'info').upper()
			source = finding.get('source', 'UNKNOWN')
			file_path = finding.get('file_path', finding.get('url', 'N/A'))
			line = finding.get('line', 'N/A')
			title = finding.get('title', 'Sin título')
			
			# Color según severidad
			tags = [severity.lower()]
			
			self.tree.insert(
				"",
				tk.END,
				text=str(idx),
				values=(severity, source, file_path, line, title),
				tags=tags
			)
		
		# Configurar colores
		self.tree.tag_configure("critical", background="#ffcccc")
		self.tree.tag_configure("high", background="#ffe6cc")
		self.tree.tag_configure("medium", background="#ffffcc")
		self.tree.tag_configure("low", background="#e6f3ff")
		self.tree.tag_configure("info", background="#f0f0f0")
	
	def _apply_filters(self):
		"""Aplica los filtros seleccionados"""
		severity = self.severity_filter.get()
		source = self.source_filter.get()
		
		filtered = self.findings
		
		if severity != "all":
			filtered = [f for f in filtered if f.get('severity', '').lower() == severity.lower()]
		
		if source != "all":
			filtered = [f for f in filtered if f.get('source', '') == source]
		
		self._refresh_tree_with_data(filtered)
	
	def _refresh_tree_with_data(self, findings: List[Dict[str, Any]]):
		"""Refresca el treeview con datos específicos"""
		for item in self.tree.get_children():
			self.tree.delete(item)
		
		for idx, finding in enumerate(findings, 1):
			severity = finding.get('severity', 'info').upper()
			source = finding.get('source', 'UNKNOWN')
			file_path = finding.get('file_path', finding.get('url', 'N/A'))
			line = finding.get('line', 'N/A')
			title = finding.get('title', 'Sin título')
			
			tags = [severity.lower()]
			
			self.tree.insert(
				"",
				tk.END,
				text=str(idx),
				values=(severity, source, file_path, line, title),
				tags=tags
			)
	
	def _show_details(self, event):
		"""Muestra los detalles del hallazgo seleccionado"""
		selection = self.tree.selection()
		if not selection:
			return
		
		item = self.tree.item(selection[0])
		idx = int(item['text']) - 1
		
		if 0 <= idx < len(self.findings):
			finding = self.findings[idx]
			
			details = f"Título: {finding.get('title', 'N/A')}\n"
			details += f"Severidad: {finding.get('severity', 'N/A')}\n"
			details += f"Fuente: {finding.get('source', 'N/A')}\n"
			details += f"Descripción: {finding.get('description', 'N/A')}\n"
			details += f"Recomendación: {finding.get('recommendation', 'N/A')}\n"
			
			if finding.get('file_path'):
				details += f"Archivo: {finding.get('file_path')}\n"
			if finding.get('url'):
				details += f"URL: {finding.get('url')}\n"
			if finding.get('line'):
				details += f"Línea: {finding.get('line')}\n"
			
			self.details_text.delete(1.0, tk.END)
			self.details_text.insert(1.0, details)
	
	def clear_results(self):
		"""Limpia los resultados"""
		self.findings = []
		for item in self.tree.get_children():
			self.tree.delete(item)
		self.details_text.delete(1.0, tk.END)

