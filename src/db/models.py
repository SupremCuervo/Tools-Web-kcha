"""
Modelos de base de datos SQLite
"""
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

Base = declarative_base()


class Scan(Base):
	"""Modelo para escaneos"""
	__tablename__ = 'scans'
	
	id = Column(Integer, primary_key=True)
	scan_date = Column(DateTime, default=datetime.now)
	target = Column(String(500))
	analysis_level = Column(String(20))
	total_findings = Column(Integer)
	config = Column(Text)  # JSON como string


class Finding(Base):
	"""Modelo para hallazgos"""
	__tablename__ = 'findings'
	
	id = Column(Integer, primary_key=True)
	scan_id = Column(Integer)
	title = Column(String(500))
	description = Column(Text)
	severity = Column(String(20))
	file_path = Column(String(500))
	url = Column(String(500))
	line = Column(Integer)
	source = Column(String(20))
	correlated = Column(Boolean, default=False)
	recommendation = Column(Text)


class Database:
	"""Gestor de base de datos"""
	
	def __init__(self, db_path: Optional[str] = None):
		"""
		Inicializa la base de datos
		
		Args:
			db_path: Ruta al archivo de base de datos
		"""
		if db_path is None:
			db_path = Path.home() / ".sentinelcore" / "scans.db"
		
		self.db_path = Path(db_path)
		self.db_path.parent.mkdir(parents=True, exist_ok=True)
		
		self.engine = create_engine(f'sqlite:///{self.db_path}')
		Base.metadata.create_all(self.engine)
		Session = sessionmaker(bind=self.engine)
		self.session = Session()
	
	def save_scan(self, target: str, analysis_level: str, findings: List[Dict[str, Any]], config: Optional[Dict[str, Any]] = None) -> int:
		"""
		Guarda un escaneo en la base de datos
		
		Args:
			target: Objetivo del escaneo
			analysis_level: Nivel de análisis
			findings: Lista de hallazgos
			config: Configuración usada
		
		Returns:
			ID del escaneo guardado
		"""
		import json
		
		scan = Scan(
			target=target,
			analysis_level=analysis_level,
			total_findings=len(findings),
			config=json.dumps(config) if config else None
		)
		
		self.session.add(scan)
		self.session.commit()
		
		scan_id = scan.id
		
		# Guardar hallazgos
		for finding in findings:
			db_finding = Finding(
				scan_id=scan_id,
				title=finding.get('title', ''),
				description=finding.get('description', ''),
				severity=finding.get('severity', 'info'),
				file_path=finding.get('file_path', ''),
				url=finding.get('url', ''),
				line=finding.get('line', 0),
				source=finding.get('source', ''),
				correlated=finding.get('correlated', False),
				recommendation=finding.get('recommendation', '')
			)
			self.session.add(db_finding)
		
		self.session.commit()
		return scan_id
	
	def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
		"""
		Obtiene un escaneo por ID
		
		Args:
			scan_id: ID del escaneo
		
		Returns:
			Dict con información del escaneo o None
		"""
		scan = self.session.query(Scan).filter_by(id=scan_id).first()
		if not scan:
			return None
		
		findings = self.session.query(Finding).filter_by(scan_id=scan_id).all()
		
		return {
			'id': scan.id,
			'scan_date': scan.scan_date,
			'target': scan.target,
			'analysis_level': scan.analysis_level,
			'total_findings': scan.total_findings,
			'findings': [self._finding_to_dict(f) for f in findings]
		}
	
	def list_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
		"""
		Lista los últimos escaneos
		
		Args:
			limit: Número máximo de escaneos a retornar
		
		Returns:
			Lista de escaneos
		"""
		scans = self.session.query(Scan).order_by(Scan.scan_date.desc()).limit(limit).all()
		return [{
			'id': scan.id,
			'scan_date': scan.scan_date,
			'target': scan.target,
			'analysis_level': scan.analysis_level,
			'total_findings': scan.total_findings
		} for scan in scans]
	
	def compare_scans(self, scan_id1: int, scan_id2: int) -> Dict[str, Any]:
		"""
		Compara dos escaneos
		
		Args:
			scan_id1: ID del primer escaneo
			scan_id2: ID del segundo escaneo
		
		Returns:
			Dict con comparación
		"""
		from .comparison import ScanComparison
		
		comparison = ScanComparison(self)
		return comparison.compare(scan_id1, scan_id2)
	
	def _finding_to_dict(self, finding: Finding) -> Dict[str, Any]:
		"""Convierte un Finding a dict"""
		return {
			'title': finding.title,
			'description': finding.description,
			'severity': finding.severity,
			'file_path': finding.file_path,
			'url': finding.url,
			'line': finding.line,
			'source': finding.source,
			'correlated': finding.correlated,
			'recommendation': finding.recommendation
		}

