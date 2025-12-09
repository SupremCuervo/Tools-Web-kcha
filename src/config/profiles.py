"""
Gestión de perfiles de configuración
"""
import os
import yaml
from pathlib import Path
from typing import Dict, Any, List, Optional


class ProfileManager:
	"""Gestiona perfiles de configuración reutilizables"""
	
	def __init__(self, profiles_dir: Optional[str] = None):
		"""
		Inicializa el gestor de perfiles
		
		Args:
			profiles_dir: Directorio donde se guardan los perfiles
		"""
		if profiles_dir:
			self.profiles_dir = Path(profiles_dir)
		else:
			self.profiles_dir = Path.home() / ".sentinelcore" / "profiles"
		
		self.profiles_dir.mkdir(parents=True, exist_ok=True)
	
	def list_profiles(self) -> List[str]:
		"""
		Lista todos los perfiles disponibles
		
		Returns:
			Lista de nombres de perfiles
		"""
		profiles = []
		for file in self.profiles_dir.glob("*.yaml"):
			profiles.append(file.stem)
		return sorted(profiles)
	
	def save_profile(self, name: str, config: Dict[str, Any]) -> bool:
		"""
		Guarda un perfil de configuración
		
		Args:
			name: Nombre del perfil
			config: Diccionario de configuración
		
		Returns:
			True si se guardó correctamente
		"""
		try:
			profile_path = self.profiles_dir / f"{name}.yaml"
			with open(profile_path, 'w', encoding='utf-8') as f:
				yaml.dump(config, f, default_flow_style=False, allow_unicode=True)
			return True
		except Exception:
			return False
	
	def load_profile(self, name: str) -> Optional[Dict[str, Any]]:
		"""
		Carga un perfil de configuración
		
		Args:
			name: Nombre del perfil
		
		Returns:
			Dict con la configuración o None si no existe
		"""
		profile_path = self.profiles_dir / f"{name}.yaml"
		
		if not profile_path.exists():
			return None
		
		try:
			with open(profile_path, 'r', encoding='utf-8') as f:
				return yaml.safe_load(f)
		except Exception:
			return None
	
	def delete_profile(self, name: str) -> bool:
		"""
		Elimina un perfil de configuración
		
		Args:
			name: Nombre del perfil
		
		Returns:
			True si se eliminó correctamente
		"""
		profile_path = self.profiles_dir / f"{name}.yaml"
		
		if profile_path.exists():
			try:
				profile_path.unlink()
				return True
			except Exception:
				return False
		
		return False

