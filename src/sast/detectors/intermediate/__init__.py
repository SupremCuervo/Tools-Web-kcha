"""
Detectores de nivel intermedio
"""
from .data_flow import DataFlowDetector
from .xss import XSSDetector
from .dependencies import DependenciesDetector
from .ssrf import SSRFDetector
from .path_traversal import PathTraversalDetector
from .command_injection import CommandInjectionDetector
from .xxe import XXEDetector
from .csrf import CSRFDetector

__all__ = [
	'DataFlowDetector', 'XSSDetector', 'DependenciesDetector',
	'SSRFDetector', 'PathTraversalDetector', 'CommandInjectionDetector',
	'XXEDetector', 'CSRFDetector'
]
