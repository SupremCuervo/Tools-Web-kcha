"""
Scanners nivel básico
"""
from .headers import HeadersScanner
from .info_disclosure import InfoDisclosureScanner

__all__ = ['HeadersScanner', 'InfoDisclosureScanner']