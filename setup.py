"""
Setup script para SentinelCore
"""
from setuptools import setup, find_packages
from pathlib import Path

# Leer el README
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text(encoding="utf-8") if readme_file.exists() else ""

# Leer requirements
requirements_file = Path(__file__).parent / "requirements.txt"
requirements = []
if requirements_file.exists():
	with open(requirements_file, "r", encoding="utf-8") as f:
		requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
	name="sentinelcore",
	version="1.0.0",
	description="Motor de Análisis de Seguridad - Combina SAST y DAST",
	long_description=long_description,
	long_description_content_type="text/markdown",
	author="SentinelCore Team",
	author_email="",
	url="https://github.com/sentinelcore/sentinelcore",
	packages=find_packages(where="."),
	package_dir={"": "."},
	package_data={
		"": ["*.yaml", "*.yml", "*.txt"],
	},
	python_requires=">=3.10",
	install_requires=requirements,
	entry_points={
		"console_scripts": [
			"sentinelcore=src.cli.main:main",
			"sentinelcore-gui=src.gui.main_window:main",
			"sentinelcore-game=src.gui.game_style_window:main",
			"sentinelcore-main=src.main:main",
		],
	},
	classifiers=[
		"Development Status :: 4 - Beta",
		"Intended Audience :: Developers",
		"Intended Audience :: Information Technology",
		"Topic :: Security",
		"Topic :: Software Development :: Quality Assurance",
		"License :: OSI Approved :: MIT License",
		"Programming Language :: Python :: 3",
		"Programming Language :: Python :: 3.10",
		"Programming Language :: Python :: 3.11",
		"Programming Language :: Python :: 3.12",
	],
	keywords="security, sast, dast, vulnerability, scanning, analysis",
)

