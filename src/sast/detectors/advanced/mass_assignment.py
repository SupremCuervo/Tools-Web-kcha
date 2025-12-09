"""
Detector de Mass Assignment
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class MassAssignmentDetector(BaseDetector):
	"""Detecta vulnerabilidades de Mass Assignment"""
	
	def __init__(self, level: str = "advanced"):
		super().__init__(level)
		
		# Funciones que asignan datos masivamente
		self.mass_assignment_patterns = [
			'update_attributes', 'assign_attributes', 'fill',
			'Model.create', 'Model.update', 'Model.save',
			'Object.assign', 'Object.update', 'Object.merge',
			'request.POST', 'request.body', 'request.json',
			'req.body', 'req.params', 'req.query'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de Mass Assignment"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar patrones de mass assignment
		for line_num, line in enumerate(lines, 1):
			for pattern in self.mass_assignment_patterns:
				if pattern.lower() in line.lower():
					# Verificar si hay protección (whitelist/blacklist)
					has_protection = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					protection_patterns = [
						r'only', r'except', r'permit', r'allow',
						r'whitelist', r'blacklist', r'fillable',
						r'guarded', r'protected', r'attr_accessible'
					]
					
					has_protection = any(re.search(pattern, context, re.IGNORECASE) for pattern in protection_patterns)
					
					if not has_protection:
						findings.append(self.create_finding(
							title="🚨 Mass Assignment - Asignación Masiva sin Protección",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó asignación masiva de datos sin protección.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Patrón: {pattern}\n"
								f"• Riesgo: ALTO - Permite modificación de campos protegidos\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden modificar campos que no deberían ser modificables\n"
								f"• Cambio de roles, permisos, IDs de usuario\n"
								f"• Escalada de privilegios\n"
								f"• Modificación de campos administrativos\n"
								f"• Violación de integridad de datos\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una aplicación actualiza un usuario:\n"
								f"  user.update_attributes(request.POST)\n"
								f"Un atacante podría enviar:\n"
								f"  POST /user/update\n"
								f"  {{username: 'attacker', role: 'admin', is_admin: true}}\n"
								f"Para escalar privilegios\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Usa whitelist de campos permitidos (only, permit)\n"
								f"2. Usa blacklist de campos protegidos (except, guarded)\n"
								f"3. Valida explícitamente cada campo\n"
								f"4. Separa campos editables de campos administrativos\n"
								f"5. Implementa control de acceso a nivel de campo"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=0,
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: user.update_attributes(request.POST)\n"
								"✅ BIEN (Rails):\n"
								"  user.update(user_params)\n"
								"  # user_params solo permite campos específicos\n\n"
								"✅ BIEN (Django):\n"
								"  form = UserForm(request.POST, instance=user)\n"
								"  # Form solo incluye campos permitidos\n\n"
								"✅ BIEN (Laravel):\n"
								"  $user->fill($request->only(['name', 'email']))"
							)
						))
						break
		
		return findings
