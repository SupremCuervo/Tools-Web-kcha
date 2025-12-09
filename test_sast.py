"""
Script de prueba para verificar que los detectores SAST funcionen correctamente
"""
import sys
from pathlib import Path

# Agregar el directorio raíz al path
sys.path.insert(0, str(Path(__file__).parent))

from src.sast.engine import SASTEngine

def test_sast_analysis():
	"""Prueba el análisis SAST con el archivo de prueba"""
	print("=" * 60)
	print("PRUEBA DE ANÁLISIS SAST - SENTINELCORE")
	print("=" * 60)
	print()
	
	# Crear motor SAST con nivel avanzado
	engine = SASTEngine(analysis_level="advanced", parallel=False)
	
	# Archivo de prueba
	test_file = "test_vulnerable_code.py"
	
	if not Path(test_file).exists():
		print(f"[ERROR] No se encuentra el archivo {test_file}")
		return
	
	print(f"Analizando: {test_file}")
	print(f"Nivel de análisis: advanced")
	print(f"Detectores activos: {len(engine.detectors)}")
	print()
	print("-" * 60)
	
	# Analizar el archivo
	try:
		print("Ejecutando análisis...")
		results = engine.analyze_file(test_file)
		
		print(f"Resultados obtenidos: {len(results) if results else 0} hallazgos")
		
		if results:
			# Mostrar estructura del primer finding para debug
			if results:
				print(f"\n[DEBUG] Estructura del primer finding:")
				print(f"  Tipo: {type(results[0])}")
				print(f"  Keys: {list(results[0].keys()) if isinstance(results[0], dict) else 'No es dict'}")
				if isinstance(results[0], dict):
					for key, value in list(results[0].items())[:3]:
						print(f"  {key}: {type(value)} = {str(value)[:50]}")
			
			print(f"\n✅ Se encontraron {len(results)} vulnerabilidades:\n")
			
			# Agrupar por severidad
			by_severity = {}
			for finding in results:
				if not isinstance(finding, dict):
					print(f"[WARN] Finding no es dict: {type(finding)}")
					continue
				
				severity = finding.get('severity', 'UNKNOWN')
				if hasattr(severity, 'name'):  # Si es un Enum
					severity_str = severity.name
				elif isinstance(severity, str):
					severity_str = severity
				else:
					severity_str = str(severity)
				
				if severity_str not in by_severity:
					by_severity[severity_str] = []
				by_severity[severity_str].append(finding)
			
			# Mostrar resultados (severity es string: "critical", "high", etc.)
			severity_order = ['critical', 'high', 'medium', 'low', 'info']
			severity_emoji = {
				'critical': '🔴',
				'high': '🟠',
				'medium': '🟡',
				'low': '🟢',
				'info': '🔵'
			}
			
			for severity in severity_order:
				if severity in by_severity:
					emoji = severity_emoji.get(severity, '⚪')
					print(f"\n{'='*60}")
					print(f"{emoji} {severity.upper()}: {len(by_severity[severity])} vulnerabilidades")
					print(f"{'='*60}")
					
					for i, finding in enumerate(by_severity[severity][:10], 1):  # Mostrar las primeras 10
						title = finding.get('title', 'Sin título')
						line = finding.get('line', 0)
						code = finding.get('code_snippet', '')
						detector = finding.get('detector', 'Unknown')
						
						print(f"\n  {i}. [{detector}] Línea {line}: {title}")
						if code:
							code_preview = code[:80].replace('\n', ' ')
							print(f"     Código: {code_preview}...")
					
					if len(by_severity[severity]) > 10:
						print(f"\n  ... y {len(by_severity[severity]) - 10} más")
			
			# Mostrar estadísticas
			print(f"\n{'='*60}")
			print("📊 ESTADÍSTICAS:")
			print(f"{'='*60}")
			print(f"Total de vulnerabilidades: {len(results)}")
			for severity in severity_order:
				if severity in by_severity:
					print(f"  {severity.upper()}: {len(by_severity[severity])}")
		else:
			print("\n⚠️ No se encontraron vulnerabilidades")
			print("Esto puede indicar:")
			print("  - Los detectores no están funcionando correctamente")
			print("  - El código de prueba no tiene las vulnerabilidades esperadas")
			print("  - Hay errores en los detectores")
		
		print("\n" + "=" * 60)
		print("✅ Análisis completado")
		print("=" * 60)
		
	except Exception as e:
		print(f"\n❌ Error durante el análisis: {e}")
		import traceback
		traceback.print_exc()

if __name__ == '__main__':
	test_sast_analysis()

