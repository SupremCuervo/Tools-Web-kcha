"""
Gestor de reglas personalizadas
"""
import os
import yaml
from pathlib import Path
from typing import List, Dict, Any, Optional


class RulesManager:
	"""Gestiona reglas personalizadas de detección"""
	
	def __init__(self, rules_path: Optional[str] = None):
		"""
		Inicializa el gestor de reglas
		
		Args:
			rules_path: Directorio donde se guardan las reglas personalizadas
		"""
		if rules_path:
			self.rules_path = Path(rules_path)
		else:
			self.rules_path = Path.cwd() / "rules" / "custom"
		
		self.rules_path.mkdir(parents=True, exist_ok=True)
		self.custom_rules: List[Dict[str, Any]] = []
		self._load_rules()
	
	def _load_rules(self) -> None:
		"""Carga todas las reglas personalizadas"""
		if not self.rules_path.exists():
			return
		
		for rule_file in self.rules_path.glob("*.yaml"):
			try:
				with open(rule_file, 'r', encoding='utf-8') as f:
					rule = yaml.safe_load(f)
					if rule:
						rule['file'] = str(rule_file)
						self.custom_rules.append(rule)
			except Exception:
				# Continuar con otras reglas si una falla
				continue
	
	def get_rules(self) -> List[Dict[str, Any]]:
		"""
		Obtiene todas las reglas personalizadas
		
		Returns:
			Lista de reglas
		"""
		return self.custom_rules
	
	def add_rule(self, rule: Dict[str, Any]) -> bool:
		"""
		Agrega una nueva regla personalizada
		
		Args:
			rule: Dict con la definición de la regla
		
		Returns:
			True si se agregó correctamente
		"""
		try:
			rule_name = rule.get('name', 'rule')
			rule_file = self.rules_path / f"{rule_name}.yaml"
			
			with open(rule_file, 'w', encoding='utf-8') as f:
				yaml.dump(rule, f, default_flow_style=False, allow_unicode=True)
			
			rule['file'] = str(rule_file)
			self.custom_rules.append(rule)
			return True
		except Exception:
			return False
	
	def remove_rule(self, rule_name: str) -> bool:
		"""
		Elimina una regla personalizada
		
		Args:
			rule_name: Nombre de la regla a eliminar
		
		Returns:
			True si se eliminó correctamente
		"""
		rule_file = self.rules_path / f"{rule_name}.yaml"
		
		if rule_file.exists():
			try:
				rule_file.unlink()
				self.custom_rules = [r for r in self.custom_rules if r.get('name') != rule_name]
				return True
			except Exception:
				return False
		
		return False

