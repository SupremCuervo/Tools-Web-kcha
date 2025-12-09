"""
Test específico para el scanner de bypass de 403
"""
from src.dast.scanners.advanced.forbidden_bypass import ForbiddenBypassScanner

# Crear scanner
scanner = ForbiddenBypassScanner(level="advanced")

# Simular endpoint con 403
endpoint_403 = {
	'url': 'http://sigae.upt.edu.mx/',
	'status_code': 403,
	'method': 'GET'
}

print(">>> Probando bypass de 403...")
print(f"URL: {endpoint_403['url']}")
print(f"Status: {endpoint_403['status_code']}\n")

# Escanear
findings = scanner.scan(endpoint_403)

print(f">>> Hallazgos encontrados: {len(findings)}\n")

for finding in findings:
	print(f"[{finding.get('severity', 'unknown').upper()}] {finding.get('title', 'Sin título')}")
	print(f"  URL: {finding.get('url', 'N/A')}")
	print(f"  Desc: {finding.get('description', '')[:100]}...")
	print()

