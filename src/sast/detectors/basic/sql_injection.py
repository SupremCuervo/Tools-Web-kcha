"""
Detector de SQL injection en código
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class SQLInjectionDetector(BaseDetector):
	"""Detecta posibles vulnerabilidades de SQL injection"""
	
	def __init__(self, level: str = "basic"):
		super().__init__(level)
		# Patrones de construcción de queries SQL peligrosas
		self.dangerous_patterns = [
			(r'execute\s*\([^)]*\+', 'SQL query concatenation'),
			(r'query\s*\([^)]*\+', 'SQL query concatenation'),
			(r'cursor\.execute\s*\([^)]*%', 'SQL query with % formatting'),
			(r'cursor\.execute\s*\([^)]*\.format', 'SQL query with .format()'),
			(r'\.query\s*\([^)]*\+', 'SQL query concatenation'),
		]
		
		# Funciones SQL comunes
		self.sql_functions = ['execute', 'query', 'exec', 'executeQuery', 'executeUpdate']
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta posibles vulnerabilidades de SQL injection
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar patrones peligrosos de concatenación
		for pattern, description in self.dangerous_patterns:
			for line_num, line in enumerate(lines, 1):
				match = re.search(pattern, line, re.IGNORECASE)
				if match:
					# Verificar si hay uso de variables en la query
					if re.search(r'["\'].*%[sd]|["\'].*\{.*\}', line):
						findings.append(self.create_finding(
							title="🚨 SQL Injection - Construcción Insegura de Queries",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó construcción insegura de consultas SQL mediante concatenación de strings.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}, Columna {match.start()}\n"
								f"• Tipo: {description}\n"
								f"• Riesgo: ALTO - Permite inyección SQL\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden modificar la estructura de la consulta SQL\n"
								f"• Permite acceso no autorizado a la base de datos\n"
								f"• Puede resultar en robo, modificación o eliminación de datos\n"
								f"• Posibilidad de ejecutar comandos del sistema en algunos casos\n"
								f"• Violación masiva de privacidad y cumplimiento normativo\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si un input de usuario se concatena directamente:\n"
								f"  query = \"SELECT * FROM users WHERE id = \" + user_input\n"
								f"Un atacante podría ingresar: '1 OR 1=1' para acceder a todos los registros\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Usa prepared statements o consultas parametrizadas\n"
								f"2. NUNCA concatenes input del usuario directamente en queries SQL\n"
								f"3. Valida y sanitiza todos los inputs antes de usarlos\n"
								f"4. Usa ORMs (Object-Relational Mapping) que manejan esto automáticamente\n"
								f"5. Implementa principio de menor privilegio en la BD\n"
								f"6. Usa whitelisting para validar inputs cuando sea posible"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=match.start(),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: query = \"SELECT * FROM users WHERE id = \" + user_id\n"
								"✅ BIEN: cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n\n"
								"Para Python:\n"
								"• Usa ? o %s como placeholders\n"
								"• Pasa parámetros como tupla o lista separada\n"
								"• Ejemplo: cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))\n\n"
								"Para otros lenguajes:\n"
								"• Java: PreparedStatement con ?\n"
								"• PHP: PDO con placeholders\n"
								"• .NET: SqlParameter con @param"
							)
						))
		
		# Buscar llamadas a funciones SQL con variables
		for func_name in self.sql_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				args = call.get('args', [])
				for arg in args:
					if isinstance(arg, str) and ('+' in arg or '%' in arg or '{' in arg):
						findings.append(self.create_finding(
							title="Possible SQL Injection",
							description=f"La función {func_name} está siendo llamada con argumentos que pueden contener concatenación de strings.",
							severity=Severity.MEDIUM,
							line=call.get('line', 0),
							col=call.get('col', 0),
							code_snippet=f"{func_name}(...)",
							recommendation="Usa parámetros parametrizados o prepared statements para prevenir SQL injection."
						))
		
		return findings

