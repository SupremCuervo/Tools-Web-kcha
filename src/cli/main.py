"""
CLI principal de SentinelCore
"""
import sys
import argparse
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel

from ..config.loader import ConfigLoader
from ..sast.engine import SASTEngine
from ..dast.engine import DASTEngine
from ..database.engine import DatabaseAnalysisEngine
from ..correlation.engine import CorrelationEngine
from ..correlation.prioritizer import Prioritizer
from ..export.excel import ExcelExporter
from ..export.json import JSONExporter
from ..db.models import Database


console = Console()


def main():
	"""Función principal del CLI"""
	parser = argparse.ArgumentParser(description='SentinelCore - Motor de Análisis de Seguridad')
	parser.add_argument('target', help='Directorio o URL a analizar')
	parser.add_argument('--level', choices=['basic', 'intermediate', 'advanced'], default='basic',
	                   help='Nivel de análisis')
	parser.add_argument('--config', help='Archivo de configuración')
	parser.add_argument('--output', help='Directorio de salida para reportes')
	parser.add_argument('--format', choices=['excel', 'json', 'html', 'all'], default='all',
	                   help='Formato de reporte')
	parser.add_argument('--sast-only', action='store_true', help='Solo análisis estático')
	parser.add_argument('--dast-only', action='store_true', help='Solo análisis dinámico')
	
	args = parser.parse_args()
	
	# Cargar configuración
	config_loader = ConfigLoader(args.config)
	config = config_loader.load()
	
	# Actualizar nivel si se especificó
	if args.level:
		config['analysis_level'] = args.level
	
	console.print(Panel.fit("[bold green]SentinelCore[/bold green] - Análisis de Seguridad", border_style="green"))
	
	all_findings = []
	
	# Análisis SAST
	if not args.dast_only:
		console.print("\n[bold]Análisis Estático (SAST)...[/bold]")
		with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
			task = progress.add_task("Analizando código...", total=None)
			sast_engine = SASTEngine(
				analysis_level=config.get('analysis_level', 'basic'),
				parallel=config.get('sast', {}).get('parallel', True)
			)
			
			if Path(args.target).is_dir():
				findings = sast_engine.analyze_directory(args.target)
			else:
				findings = sast_engine.analyze_file(args.target)
			
			all_findings.extend(findings)
			progress.update(task, completed=True)
		
		console.print(f"[green]✓[/green] Encontrados {len(findings)} hallazgos SAST")
	
	# Análisis DAST
	if not args.sast_only:
		console.print("\n[bold]Análisis Dinámico (DAST)...[/bold]")
		if args.target.startswith('http://') or args.target.startswith('https://'):
			with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
				task = progress.add_task("Escaneando aplicación...", total=None)
				dast_engine = DASTEngine(
					analysis_level=config.get('analysis_level', 'basic'),
					timeout=config.get('dast', {}).get('timeout', 30),
					max_depth=config.get('dast', {}).get('max_depth', 5)
				)
				findings = dast_engine.analyze(args.target)
				all_findings.extend(findings)
				progress.update(task, completed=True)
			
			console.print(f"[green]✓[/green] Encontrados {len(findings)} hallazgos DAST")
		else:
			console.print("[yellow]⚠[/yellow] DAST requiere una URL. Omitiendo análisis dinámico.")
	
	# Análisis de base de datos
	if config.get('database_analysis', {}).get('enabled', True) and Path(args.target).is_dir():
		console.print("\n[bold]Análisis de Base de Datos...[/bold]")
		with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
			task = progress.add_task("Analizando consultas SQL...", total=None)
			db_engine = DatabaseAnalysisEngine(
				check_connections=config.get('database_analysis', {}).get('check_connections', True),
				test_injection=config.get('database_analysis', {}).get('test_injection', True),
				analyze_config=config.get('database_analysis', {}).get('analyze_config', True)
			)
			findings = db_engine.analyze_directory(args.target)
			all_findings.extend(findings)
			progress.update(task, completed=True)
		
		console.print(f"[green]✓[/green] Encontrados {len(findings)} hallazgos de BD")
	
	# Correlación
	if len(all_findings) > 0:
		console.print("\n[bold]Correlacionando resultados...[/bold]")
		sast_findings = [f for f in all_findings if f.get('source') != 'DAST']
		dast_findings = [f for f in all_findings if f.get('source') == 'DAST']
		
		correlation_engine = CorrelationEngine()
		correlated_findings = correlation_engine.correlate(sast_findings, dast_findings)
		
		prioritizer = Prioritizer()
		prioritized_findings = prioritizer.prioritize(correlated_findings)
		
		all_findings = prioritized_findings
	
	# Mostrar resumen
	console.print("\n[bold]Resumen de Hallazgos:[/bold]")
	show_summary(all_findings)
	
	# Guardar en base de datos
	db = Database()
	scan_id = db.save_scan(args.target, config.get('analysis_level', 'basic'), all_findings, config)
	console.print(f"\n[green]✓[/green] Escaneo guardado (ID: {scan_id})")
	
	# Exportar reportes
	if args.output:
		output_dir = Path(args.output)
		output_dir.mkdir(parents=True, exist_ok=True)
		
		console.print(f"\n[bold]Exportando reportes a {output_dir}...[/bold]")
		
		if args.format in ('excel', 'all'):
			excel_exporter = ExcelExporter()
			excel_path = output_dir / "report.xlsx"
			if excel_exporter.export(all_findings, str(excel_path)):
				console.print(f"[green]✓[/green] Excel: {excel_path}")
		
		if args.format in ('json', 'all'):
			json_exporter = JSONExporter()
			json_path = output_dir / "report.json"
			if json_exporter.export(all_findings, str(json_path)):
				console.print(f"[green]✓[/green] JSON: {json_path}")


def show_summary(findings):
	"""Muestra un resumen de hallazgos"""
	table = Table(title="Resumen")
	table.add_column("Severidad", style="cyan")
	table.add_column("Cantidad", justify="right", style="magenta")
	
	severity_counts = {}
	for finding in findings:
		severity = finding.get('severity', 'info')
		severity_counts[severity] = severity_counts.get(severity, 0) + 1
	
	for severity in ['critical', 'high', 'medium', 'low', 'info']:
		count = severity_counts.get(severity, 0)
		if count > 0:
			table.add_row(severity.upper(), str(count))
	
	console.print(table)


if __name__ == '__main__':
	main()

