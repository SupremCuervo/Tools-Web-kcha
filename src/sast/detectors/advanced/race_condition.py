"""
Detector de Race Conditions
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class RaceConditionDetector(BaseDetector):
	"""Detecta posibles race conditions"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Operaciones que pueden tener race conditions
		self.race_prone_operations = [
			# Lectura-modificación-escritura sin locks
			'balance', 'amount', 'count', 'total', 'quantity',
			# Operaciones de archivos concurrentes
			'write', 'append', 'create', 'delete',
			# Operaciones de base de datos sin transacciones
			'update', 'insert', 'delete'
		]
		
		# Patrones de sincronización
		self.sync_patterns = [
			'lock', 'mutex', 'semaphore', 'synchronized',
			'threading.Lock', 'multiprocessing.Lock',
			'@synchronized', 'synchronize', 'atomic'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta posibles race conditions"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar operaciones que modifican estado compartido
		for line_num, line in enumerate(lines, 1):
			# Buscar operaciones de lectura-modificación-escritura
			for operation in self.race_prone_operations:
				if operation in line.lower():
					# Verificar si hay sincronización
					has_sync = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					has_sync = any(re.search(pattern, context, re.IGNORECASE) for pattern in self.sync_patterns)
					
					# Buscar patrones de incremento/decremento
					has_increment = re.search(r'\+\+|--|[\+\-]=', line)
					
					if has_increment and not has_sync:
						findings.append(self.create_finding(
							title="🚨 Race Condition - Operación No Atómica",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Posible race condition en operación de modificación de estado.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Operación: {operation}\n"
								f"• Riesgo: ALTO - Condición de carrera\n\n"
								f"🔍 IMPACTO:\n"
								f"• Múltiples threads/requests pueden modificar el mismo recurso simultáneamente\n"
								f"• Pérdida de datos o inconsistencias\n"
								f"• En sistemas financieros puede resultar en pérdidas\n"
								f"• Violación de integridad de datos\n\n"
								f"💥 EJEMPLO:\n"
								f"Si dos requests simultáneos hacen:\n"
								f"  balance = get_balance()  # Lee 100\n"
								f"  balance += 50            # Modifica\n"
								f"  save_balance(balance)    # Guarda\n"
								f"Ambos pueden leer 100, resultando en pérdida de una transacción\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Usa locks/mutexes para operaciones críticas\n"
								f"2. Usa transacciones de base de datos\n"
								f"3. Usa operaciones atómicas (incremento atómico)\n"
								f"4. Implementa versionado optimista (optimistic locking)\n"
								f"5. Usa colas para serializar operaciones críticas"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=0,
							code_snippet=line.strip(),
							recommendation="Implementa sincronización adecuada o usa operaciones atómicas para prevenir race conditions."
						))
		
		return findings


