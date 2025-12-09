"""
Detector de XXE (XML External Entity)
"""
import re
from typing import List, Dict, Any
from ..base import BaseDetector, Severity


class XXEDetector(BaseDetector):
	"""Detecta vulnerabilidades de XXE"""
	
	def __init__(self, level: str = "intermediate"):
		super().__init__(level)
		
		# Funciones de parsing XML
		self.xml_functions = [
			'xml.etree.ElementTree.parse', 'xml.etree.ElementTree.fromstring',
			'lxml.etree.parse', 'lxml.etree.fromstring', 'xml.dom.minidom.parse',
			'xml.sax.parse', 'xml.sax.parseString', 'SimpleXMLElement',
			'DOMDocument.load', 'DOMDocument.loadXML', 'XmlDocument.Load',
			'XDocument.Load', 'DocumentBuilder.parse'
		]
	
	def detect(self, parser: Any, file_path: str) -> List[Dict[str, Any]]:
		"""Detecta vulnerabilidades de XXE"""
		findings = []
		source = parser.read_source()
		lines = source.split('\n')
		
		# Buscar funciones de parsing XML
		for func_name in self.xml_functions:
			calls = parser.get_function_calls(func_name)
			for call in calls:
				line_num = call.get('line', 0)
				if line_num == 0:
					continue
				
				line = lines[line_num - 1] if line_num <= len(lines) else ""
				
				# Verificar si usa input del usuario
				user_input_patterns = [
					r'request\.', r'input\(', r'argv', r'\$_GET', r'\$_POST',
					r'req\.', r'params\.', r'query\.', r'body\.', r'form\.'
				]
				
				has_user_input = any(re.search(pattern, line, re.IGNORECASE) for pattern in user_input_patterns)
				
				if has_user_input:
					# Verificar si hay protección contra XXE
					has_protection = False
					start_line = max(0, line_num - 10)
					end_line = min(len(lines), line_num + 10)
					context = '\n'.join(lines[start_line:end_line])
					
					protection_patterns = [
						r'resolve_entities.*False', r'no_network.*True',
						r'XMLParser.*resolve_entities=False', r'defusedxml',
						r'DisableProhibitDtd', r'ProhibitDtd.*True',
						r'XMLInputFactory.*setProperty.*XMLInputFactory.SUPPORT_DTD.*false'
					]
					
					has_protection = any(re.search(pattern, context, re.IGNORECASE) for pattern in protection_patterns)
					
					if not has_protection:
						findings.append(self.create_finding(
							title="🚨 XXE (XML External Entity) - Parsing XML Inseguro",
							description=(
								f"⚠️ VULNERABILIDAD ALTA: Se detectó uso de {func_name} con input del usuario sin protección contra XXE.\n\n"
								f"📋 DETALLES:\n"
								f"• Ubicación: Línea {line_num}\n"
								f"• Función: {func_name}\n"
								f"• Riesgo: ALTO - Permite acceso a archivos y SSRF\n\n"
								f"🔍 IMPACTO:\n"
								f"• Los atacantes pueden leer archivos del sistema\n"
								f"• Acceso a archivos sensibles (/etc/passwd, config files)\n"
								f"• SSRF mediante entidades externas\n"
								f"• Denial of Service (Billion Laughs attack)\n"
								f"• Posible RCE en algunos casos\n\n"
								f"💥 EJEMPLO DE ATAQUE:\n"
								f"Si una aplicación parsea XML del usuario:\n"
								f"  <?xml version=\"1.0\"?>\n"
								f"  <!DOCTYPE foo [\n"
								f"    <!ENTITY xxe SYSTEM \"file:///etc/passwd\">\n"
								f"  ]>\n"
								f"  <foo>&xxe;</foo>\n"
								f"Puede leer archivos del sistema\n\n"
								f"💡 SOLUCIÓN:\n"
								f"1. Deshabilita procesamiento de entidades externas\n"
								f"2. Usa defusedxml (Python) o equivalente\n"
								f"3. Configura el parser para no resolver entidades\n"
								f"4. Valida y sanitiza XML antes de parsearlo\n"
								f"5. Usa formatos más seguros como JSON cuando sea posible\n"
								f"6. Implementa whitelist de elementos XML permitidos"
							),
							severity=Severity.HIGH,
							line=line_num,
							col=call.get('col', 0),
							code_snippet=line.strip(),
							recommendation=(
								"🔒 REMEDIACIÓN:\n"
								"❌ MAL: xml.etree.ElementTree.parse(user_xml)\n"
								"✅ BIEN (Python):\n"
								"  from defusedxml import ElementTree\n"
								"  tree = ElementTree.parse(user_xml)\n\n"
								"O con lxml:\n"
								"  from lxml import etree\n"
								"  parser = etree.XMLParser(resolve_entities=False, no_network=True)\n"
								"  tree = etree.parse(user_xml, parser)\n\n"
								"O deshabilita DTD completamente."
							)
						))
		
		return findings


