"""
Integración con Git
"""
from typing import List, Dict, Any, Optional
from pathlib import Path

try:
	import git
	GIT_AVAILABLE = True
except ImportError:
	GIT_AVAILABLE = False


class GitIntegration:
	"""Integración con repositorios Git"""
	
	def __init__(self, repo_path: Optional[str] = None):
		"""
		Inicializa la integración con Git
		
		Args:
			repo_path: Ruta al repositorio Git
		"""
		if not GIT_AVAILABLE:
			raise ImportError("GitPython no está instalado. Instala con: pip install GitPython")
		
		if repo_path:
			self.repo_path = Path(repo_path)
		else:
			self.repo_path = Path.cwd()
		
		try:
			self.repo = git.Repo(self.repo_path)
		except Exception:
			self.repo = None
	
	def get_modified_files(self, commit_range: Optional[str] = None) -> List[str]:
		"""
		Obtiene archivos modificados
		
		Args:
			commit_range: Rango de commits (ej: "HEAD~1..HEAD")
		
		Returns:
			Lista de rutas de archivos modificados
		"""
		if not self.repo:
			return []
		
		try:
			if commit_range:
				commits = list(self.repo.iter_commits(commit_range))
				if not commits:
					return []
				
				# Obtener diff entre commits
				old_commit = commits[-1]
				new_commit = commits[0]
				diff = old_commit.diff(new_commit)
			else:
				# Archivos modificados en el working directory
				diff = self.repo.index.diff(None)
			
			files = []
			for item in diff:
				if hasattr(item, 'a_path'):
					files.append(str(self.repo_path / item.a_path))
				elif hasattr(item, 'b_path'):
					files.append(str(self.repo_path / item.b_path))
			
			return list(set(files))  # Eliminar duplicados
		
		except Exception:
			return []
	
	def get_commit_info(self, commit_hash: Optional[str] = None) -> Optional[Dict[str, Any]]:
		"""
		Obtiene información de un commit
		
		Args:
			commit_hash: Hash del commit (None para HEAD)
		
		Returns:
			Dict con información del commit o None
		"""
		if not self.repo:
			return None
		
		try:
			if commit_hash:
				commit = self.repo.commit(commit_hash)
			else:
				commit = self.repo.head.commit
			
			return {
				'hash': commit.hexsha,
				'message': commit.message,
				'author': commit.author.name,
				'date': commit.committed_datetime.isoformat(),
				'files': [item.a_path for item in commit.stats.files.keys()]
			}
		
		except Exception:
			return None

