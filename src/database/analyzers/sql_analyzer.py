"""
Analizador de consultas SQL
"""
import re
from typing import List, Dict, Any, Optional
from pathlib import Path


class SQLAnalyzer:
	"""Analiza consultas SQL en el código"""
	
	def __init__(self):
		# Patrones de consultas SQL peligrosas
		self.dangerous_patterns = [
			(r'SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\+', 'SQL concatenation in WHERE'),
			(r'INSERT\s+INTO\s+.*\s+VALUES\s*\([^)]*\+', 'SQL concatenation in INSERT'),
			(r'UPDATE\s+.*\s+SET\s+.*\+', 'SQL concatenation in UPDATE'),
			(r'DELETE\s+FROM\s+.*\s+WHERE\s+.*\+', 'SQL concatenation in DELETE'),
		]
		
		# Funciones SQL comunes
		self.sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER']
	
	def analyze_file(self, file_path: str, source_code: str) -> List[Dict[str, Any]]:
		"""
		Analiza un archivo en busca de consultas SQL
		
		Args:
			file_path: Ruta al archivo
			source_code: Código fuente
		
		Returns:
			Lista de consultas SQL encontradas con información
		"""
		findings = []
		lines = source_code.split('\n')
		
		# Buscar consultas SQL
		for line_num, line in enumerate(lines, 1):
			# Buscar strings que contengan SQL
			sql_queries = self._extract_sql_queries(line)
			
			for query_info in sql_queries:
				query = query_info['query']
				col = query_info['col']
				
				# Analizar la consulta
				analysis = self._analyze_query(query)
				
				if analysis['is_dangerous']:
					findings.append({
						'file_path': file_path,
						'line': line_num,
						'col': col,
						'query': query,
						'type': analysis['type'],
						'risk': analysis['risk'],
						'description': analysis['description']
					})
		
		return findings
	
	def _extract_sql_queries(self, line: str) -> List[Dict[str, Any]]:
		"""
		Extrae consultas SQL de una línea de código
		
		Args:
			line: Línea de código
		
		Returns:
			Lista de consultas encontradas
		"""
		queries = []
		
		# Buscar strings que contengan palabras clave SQL
		string_pattern = r'["\']([^"\']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)[^"\']*)["\']'
		matches = re.finditer(string_pattern, line, re.IGNORECASE)
		
		for match in matches:
			query = match.group(1)
			# Verificar que realmente sea SQL
			if any(keyword in query.upper() for keyword in self.sql_keywords):
				queries.append({
					'query': query,
					'col': match.start()
				})
		
		return queries
	
	def _analyze_query(self, query: str) -> Dict[str, Any]:
		"""
		Analiza una consulta SQL para detectar problemas
		
		Args:
			query: Consulta SQL
		
		Returns:
			Dict con análisis de la consulta
		"""
		query_upper = query.upper()
		
		# Verificar concatenación
		if '+' in query or '%' in query or '{' in query:
			return {
				'is_dangerous': True,
				'type': 'concatenation',
				'risk': 'high',
				'description': 'La consulta usa concatenación de strings, lo cual puede ser vulnerable a SQL injection.'
			}
		
		# Verificar uso de variables sin parámetros
		if re.search(r'\$\{|\$\w+', query):
			return {
				'is_dangerous': True,
				'type': 'variable_interpolation',
				'risk': 'high',
				'description': 'La consulta usa interpolación de variables, lo cual puede ser vulnerable a SQL injection.'
			}
		
		# Verificar prepared statements
		if '?' in query or '%s' in query or ':param' in query.lower():
			return {
				'is_dangerous': False,
				'type': 'parameterized',
				'risk': 'low',
				'description': 'La consulta parece usar parámetros, lo cual es más seguro.'
			}
		
		return {
			'is_dangerous': False,
			'type': 'static',
			'risk': 'low',
			'description': 'Consulta SQL estática sin variables.'
		}

