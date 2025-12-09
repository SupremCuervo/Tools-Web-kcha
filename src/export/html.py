"""
Exportación a HTML
"""
from typing import List, Dict, Any
from pathlib import Path
from datetime import datetime


class HTMLExporter:
	"""Exporta resultados a formato HTML"""
	
	def export(self, findings: List[Dict[str, Any]], output_path: str) -> bool:
		"""
		Exporta hallazgos a un archivo HTML
		
		Args:
			findings: Lista de hallazgos
			output_path: Ruta del archivo HTML a crear
		
		Returns:
			True si se exportó correctamente
		"""
		try:
			html = self._generate_html(findings)
			
			output_path_obj = Path(output_path)
			output_path_obj.parent.mkdir(parents=True, exist_ok=True)
			
			with open(output_path, 'w', encoding='utf-8') as f:
				f.write(html)
			
			return True
		
		except Exception:
			return False
	
	def _generate_html(self, findings: List[Dict[str, Any]]) -> str:
		"""
		Genera el HTML del reporte
		
		Args:
			findings: Lista de hallazgos
		
		Returns:
			HTML como string
		"""
		html = f"""<!DOCTYPE html>
<html>
<head>
	<meta charset="UTF-8">
	<title>Reporte de Seguridad - SentinelCore</title>
	<style>
		body {{ font-family: Arial, sans-serif; margin: 20px; }}
		table {{ border-collapse: collapse; width: 100%; }}
		th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
		th {{ background-color: #366092; color: white; }}
		.critical {{ background-color: #ff0000; color: white; }}
		.high {{ background-color: #ff6600; color: white; }}
		.medium {{ background-color: #ffcc00; }}
		.low {{ background-color: #00ccff; }}
		.info {{ background-color: #cccccc; }}
	</style>
</head>
<body>
	<h1>Reporte de Seguridad</h1>
	<p>Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
	<p>Total de hallazgos: {len(findings)}</p>
	
	<table>
		<tr>
			<th>Severidad</th>
			<th>Título</th>
			<th>Descripción</th>
			<th>Archivo/URL</th>
			<th>Línea</th>
			<th>Fuente</th>
		</tr>
"""
		
		for finding in findings:
			severity = finding.get('severity', 'info')
			title = finding.get('title', '')
			description = finding.get('description', '')
			file_path = finding.get('file_path', finding.get('url', ''))
			line = finding.get('line', '')
			source = finding.get('source', '')
			
			html += f"""
		<tr>
			<td class="{severity}">{severity.upper()}</td>
			<td>{title}</td>
			<td>{description}</td>
			<td>{file_path}</td>
			<td>{line}</td>
			<td>{source}</td>
		</tr>
"""
		
		html += """
	</table>
</body>
</html>
"""
		
		return html

