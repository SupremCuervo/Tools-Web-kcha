"""
Sistema de caché para resultados
"""
import hashlib
import json
from typing import Any, Optional
from pathlib import Path
import pickle


class Cache:
	"""Sistema de caché simple"""
	
	def __init__(self, cache_dir: Optional[str] = None):
		"""
		Inicializa el caché
		
		Args:
			cache_dir: Directorio del caché
		"""
		if cache_dir:
			self.cache_dir = Path(cache_dir)
		else:
			self.cache_dir = Path.home() / ".sentinelcore" / "cache"
		
		self.cache_dir.mkdir(parents=True, exist_ok=True)
	
	def get(self, key: str) -> Optional[Any]:
		"""
		Obtiene un valor del caché
		
		Args:
			key: Clave del caché
		
		Returns:
			Valor cacheado o None
		"""
		cache_file = self.cache_dir / f"{self._hash_key(key)}.pkl"
		
		if cache_file.exists():
			try:
				with open(cache_file, 'rb') as f:
					return pickle.load(f)
			except Exception:
				return None
		
		return None
	
	def set(self, key: str, value: Any) -> bool:
		"""
		Guarda un valor en el caché
		
		Args:
			key: Clave del caché
			value: Valor a guardar
		
		Returns:
			True si se guardó correctamente
		"""
		cache_file = self.cache_dir / f"{self._hash_key(key)}.pkl"
		
		try:
			with open(cache_file, 'wb') as f:
				pickle.dump(value, f)
			return True
		except Exception:
			return False
	
	def clear(self) -> bool:
		"""
		Limpia el caché
		
		Returns:
			True si se limpió correctamente
		"""
		try:
			for cache_file in self.cache_dir.glob("*.pkl"):
				cache_file.unlink()
			return True
		except Exception:
			return False
	
	def _hash_key(self, key: str) -> str:
		"""Genera un hash de la clave"""
		return hashlib.md5(key.encode()).hexdigest()

