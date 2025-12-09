"""
Utilidades para procesamiento paralelo
"""
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
from typing import List, Callable, Any, Optional
import os


def parallel_map(func: Callable, items: List[Any], max_workers: Optional[int] = None, use_processes: bool = False) -> List[Any]:
	"""
	Ejecuta una función en paralelo sobre una lista de items
	
	Args:
		func: Función a ejecutar
		items: Lista de items a procesar
		max_workers: Número máximo de workers (None para usar CPU count)
		use_processes: Si usar procesos en lugar de threads
	
	Returns:
		Lista de resultados
	"""
	if max_workers is None:
		max_workers = os.cpu_count() or 4
	
	executor_class = ProcessPoolExecutor if use_processes else ThreadPoolExecutor
	
	results = []
	with executor_class(max_workers=max_workers) as executor:
		future_to_item = {executor.submit(func, item): item for item in items}
		
		for future in as_completed(future_to_item):
			try:
				result = future.result()
				results.append(result)
			except Exception:
				# Continuar con otros items si uno falla
				continue
	
	return results

