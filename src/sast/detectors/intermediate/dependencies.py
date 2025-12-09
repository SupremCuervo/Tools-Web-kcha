"""
Detector de dependencias vulnerables
"""
import re
from typing import List, Dict, Any
from pathlib import Path
from ..base import BaseDetector, Severity


class DependenciesDetector(BaseDetector):
	"""Detecta dependencias vulnerables en archivos de configuración"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		self.dependency_files = {
			'requirements.txt': r'^([a-zA-Z0-9_-]+)==?([0-9.]+)',
			'package.json': r'"([^"]+)":\s*"([^"]+)"',
			'pom.xml': r'<artifactId>([^<]+)</artifactId>',
			'Gemfile': r'gem\s+["\']([^"\']+)["\']',
			'composer.json': r'"([^"]+)":\s*"([^"]+)"',
		}
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""
		Detecta dependencias vulnerables
		
		Args:
			parser: Instancia del parser
			file_path: Ruta al archivo
		
		Returns:
			Lista de vulnerabilidades detectadas
		"""
		findings = []
		file_path_obj = Path(file_path)
		
		# Buscar archivos de dependencias en el mismo directorio
		parent_dir = file_path_obj.parent
		
		for dep_file_name, pattern in self.dependency_files.items():
			dep_file = parent_dir / dep_file_name
			if dep_file.exists():
				try:
					with open(dep_file, 'r', encoding='utf-8', errors='ignore') as f:
						content = f.read()
					
					# Buscar dependencias sin versión específica (riesgo)
					if dep_file_name == 'package.json':
						# Buscar versiones con ^ o ~ (permiten actualizaciones)
						loose_versions = re.findall(r'"([^"]+)":\s*"[\^~]([^"]+)"', content)
						for pkg_name, version in loose_versions:
							findings.append(self.create_finding(
								title="Loose Dependency Version",
								description=f"La dependencia '{pkg_name}' usa una versión flexible (^ o ~) que puede permitir actualizaciones automáticas vulnerables.",
								severity=Severity.MEDIUM,
								line=0,
								col=0,
								code_snippet=f"{pkg_name}: {version}",
								recommendation="Fija versiones exactas de dependencias para prevenir actualizaciones automáticas que puedan introducir vulnerabilidades."
							))
					
					# Buscar dependencias conocidas como vulnerables
					# (En una implementación real, esto consultaría una base de datos CVE)
					vulnerable_packages = [
						'express', 'lodash', 'jquery', 'moment'
					]
					
					for vuln_pkg in vulnerable_packages:
						if re.search(rf'["\']?{vuln_pkg}["\']?', content, re.IGNORECASE):
							findings.append(self.create_finding(
								title="Potentially Vulnerable Dependency",
								description=f"Se encontró la dependencia '{vuln_pkg}' que ha tenido vulnerabilidades conocidas. Verifica que estés usando una versión segura.",
								severity=Severity.MEDIUM,
								line=0,
								col=0,
								code_snippet=vuln_pkg,
								recommendation="Revisa las vulnerabilidades conocidas (CVE) para esta dependencia y actualiza a una versión segura si es necesario."
							))
				
				except Exception:
					continue
		
		return findings

