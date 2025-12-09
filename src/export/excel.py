"""
Exportación a Excel
"""
from typing import List, Dict, Any
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter


class ExcelExporter:
	"""Exporta resultados a formato Excel"""
	
	def __init__(self):
		self.severity_colors = {
			'critical': 'FF0000',  # Rojo
			'high': 'FF6600',     # Naranja
			'medium': 'FFCC00',   # Amarillo
			'low': '00CCFF',      # Azul claro
			'info': 'CCCCCC'      # Gris
		}
	
	def export(self, findings: List[Dict[str, Any]], output_path: str) -> bool:
		"""
		Exporta hallazgos a un archivo Excel
		
		Args:
			findings: Lista de hallazgos
			output_path: Ruta del archivo Excel a crear
		
		Returns:
			True si se exportó correctamente
		"""
		try:
			wb = Workbook()
			ws = wb.active
			ws.title = "Vulnerabilidades"
			
			# Encabezados
			headers = [
				'Severidad', 'Título', 'Descripción', 'Archivo/URL',
				'Línea', 'Fuente', 'Correlacionado', 'Recomendación'
			]
			
			# Estilo de encabezado
			header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
			header_font = Font(bold=True, color="FFFFFF")
			
			for col_num, header in enumerate(headers, 1):
				cell = ws.cell(row=1, column=col_num)
				cell.value = header
				cell.fill = header_fill
				cell.font = header_font
				cell.alignment = Alignment(horizontal='center', vertical='center')
			
			# Datos
			for row_num, finding in enumerate(findings, 2):
				severity = finding.get('severity', 'info')
				title = finding.get('title', '')
				description = finding.get('description', '')
				file_path = finding.get('file_path', finding.get('url', ''))
				line = finding.get('line', '')
				source = finding.get('source', '')
				correlated = 'Sí' if finding.get('correlated', False) else 'No'
				recommendation = finding.get('recommendation', '')
				
				ws.cell(row=row_num, column=1, value=severity.upper())
				ws.cell(row=row_num, column=2, value=title)
				ws.cell(row=row_num, column=3, value=description)
				ws.cell(row=row_num, column=4, value=file_path)
				ws.cell(row=row_num, column=5, value=line)
				ws.cell(row=row_num, column=6, value=source)
				ws.cell(row=row_num, column=7, value=correlated)
				ws.cell(row=row_num, column=8, value=recommendation)
				
				# Color según severidad
				severity_color = self.severity_colors.get(severity, 'CCCCCC')
				fill = PatternFill(start_color=severity_color, end_color=severity_color, fill_type="solid")
				ws.cell(row=row_num, column=1).fill = fill
			
			# Ajustar ancho de columnas
			column_widths = [12, 30, 50, 40, 8, 10, 12, 50]
			for col_num, width in enumerate(column_widths, 1):
				ws.column_dimensions[get_column_letter(col_num)].width = width
			
			# Guardar
			output_path_obj = Path(output_path)
			output_path_obj.parent.mkdir(parents=True, exist_ok=True)
			wb.save(output_path)
			
			return True
		
		except Exception:
			return False

