"""
Cargador de configuración desde archivos YAML
"""
import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional


class ConfigLoader:
	"""Carga y gestiona la configuración de SentinelCore"""
	
	def __init__(self, config_path: Optional[str] = None):
		"""
		Inicializa el cargador de configuración
		
		Args:
			config_path: Ruta al archivo de configuración. Si es None, busca en ubicaciones por defecto
		"""
		self.config_path = config_path
		self.config: Dict[str, Any] = {}
		self.defaults_path = Path(__file__).parent / "defaults.yaml"
	
	def load(self) -> Dict[str, Any]:
		"""
		Carga la configuración desde archivo o usa valores por defecto
		
		Returns:
			Dict con la configuración cargada
		"""
		# Cargar valores por defecto primero
		if self.defaults_path.exists():
			with open(self.defaults_path, 'r', encoding='utf-8') as f:
				self.config = yaml.safe_load(f) or {}
		
		# Sobrescribir con configuración personalizada si existe
		if self.config_path and os.path.exists(self.config_path):
			with open(self.config_path, 'r', encoding='utf-8') as f:
				user_config = yaml.safe_load(f) or {}
				self._merge_config(self.config, user_config)
		else:
			# Buscar config.yaml en ubicaciones comunes
			possible_paths = [
				Path.cwd() / "config.yaml",
				Path.cwd() / "config" / "config.yaml",
				Path.home() / ".sentinelcore" / "config.yaml"
			]
			
			for path in possible_paths:
				if path.exists():
					with open(path, 'r', encoding='utf-8') as f:
						user_config = yaml.safe_load(f) or {}
						self._merge_config(self.config, user_config)
					break
		
		return self.config
	
	def _merge_config(self, base: Dict[str, Any], override: Dict[str, Any]) -> None:
		"""
		Fusiona dos diccionarios de configuración recursivamente
		
		Args:
			base: Configuración base que será modificada
			override: Configuración que sobrescribe la base
		"""
		for key, value in override.items():
			if key in base and isinstance(base[key], dict) and isinstance(value, dict):
				self._merge_config(base[key], value)
			else:
				base[key] = value
	
	def get(self, key: str, default: Any = None) -> Any:
		"""
		Obtiene un valor de configuración usando notación de punto
		
		Args:
			key: Clave en notación de punto (ej: "sast.enabled")
			default: Valor por defecto si no se encuentra
		
		Returns:
			Valor de configuración o default
		"""
		keys = key.split('.')
		value = self.config
		
		for k in keys:
			if isinstance(value, dict) and k in value:
				value = value[k]
			else:
				return default
		
		return value
	
	def set(self, key: str, value: Any) -> None:
		"""
		Establece un valor de configuración usando notación de punto
		
		Args:
			key: Clave en notación de punto (ej: "sast.enabled")
			value: Valor a establecer
		"""
		keys = key.split('.')
		config = self.config
		
		for k in keys[:-1]:
			if k not in config:
				config[k] = {}
			config = config[k]
		
		config[keys[-1]] = value

