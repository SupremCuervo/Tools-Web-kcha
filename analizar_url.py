"""
Script rápido para analizar una URL con SentinelCore
"""
from src.dast.engine import DASTEngine

def analizar_url(url: str, nivel: str = "advanced"):
	"""Analiza una URL y muestra los resultados"""
	
	print(f"\n{'='*80}")
	print(f">>> ANALIZANDO: {url}")
	print(f">>> NIVEL: {nivel}")
	print(f"{'='*80}\n")
	
	# Crear motor DAST con nivel avanzado para incluir bypass de 403
	engine = DASTEngine(analysis_level="advanced", timeout=30, max_depth=3)
	
	# Analizar
	print("[*] Iniciando análisis DAST...")
	findings = engine.analyze(url)
	
	# Mostrar resultados
	print(f"\n{'='*80}")
	print(f">>> ANÁLISIS COMPLETADO")
	print(f">>> TOTAL DE HALLAZGOS: {len(findings)}")
	print(f"{'='*80}\n")
	
	if not findings:
		print("[!] No se encontraron vulnerabilidades.")
		return
	
	# Agrupar por severidad
	by_severity = {}
	for finding in findings:
		severity = finding.get('severity', 'unknown')
		if severity not in by_severity:
			by_severity[severity] = []
		by_severity[severity].append(finding)
	
	# Resumen por severidad
	print(">>> RESUMEN DE HALLAZGOS:")
	print("-" * 80)
	severity_order = ['critical', 'high', 'medium', 'low', 'info']
	
	for severity in severity_order:
		count = len(by_severity.get(severity, []))
		if count > 0:
			symbol = {
				'critical': '[!!!]',
				'high': '[!!]',
				'medium': '[!]',
				'low': '[-]',
				'info': '[i]'
			}.get(severity, '[?]')
			print(f"  {symbol} {severity.upper():12} : {count}")
	
	print("-" * 80)
	print()
	
	# Mostrar detalles de hallazgos importantes
	print(">>> HALLAZGOS DETALLADOS:\n")
	
	for severity in severity_order:
		if severity in by_severity:
			for finding in by_severity[severity][:10]:  # Mostrar primeros 10 de cada severidad
				title = finding.get('title', 'Sin título')
				url_found = finding.get('url', 'N/A')
				description = finding.get('description', '')[:500]  # Mostrar más detalles
				
				symbol = {
					'critical': '[!!!]',
					'high': '[!!]',
					'medium': '[!]',
					'low': '[-]',
					'info': '[i]'
				}.get(severity, '[?]')
				
				print(f"{symbol} [{severity.upper()}] {title}")
				print(f"    URL: {url_found}")
				
				# Mostrar descripción completa si es sobre bypass 403
				if '403' in title or 'bypass' in description.lower():
					print(f"    Descripción completa:")
					# Dividir en líneas para mejor legibilidad
					for line in description.split('\n'):
						if line.strip():
							print(f"      {line}")
				else:
					print(f"    Desc: {description[:200]}...")
				
				# Mostrar evidencia si existe
				evidence = finding.get('evidence', '')
				if evidence:
					print(f"    Evidencia: {evidence[:150]}...")
				
				print()
	
	if len(findings) > 30:
		print(f"... y {len(findings) - 30} hallazgos más\n")

if __name__ == "__main__":
	url = "http://sigae.upt.edu.mx/"
	analizar_url(url, nivel="advanced")

