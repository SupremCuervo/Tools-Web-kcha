"""
Archivo de prueba con vulnerabilidades intencionales
para probar los detectores de SentinelCore
"""
import os
import pickle
import random
import subprocess
import yaml
import json
from flask import Flask, request, redirect, render_template_string

app = Flask(__name__)

# VULNERABILIDAD 1: Hardcoded Secret
API_KEY = "sk_live_1234567890abcdef"
PASSWORD = "admin123"
DATABASE_PASSWORD = "root:password@localhost/db"

# VULNERABILIDAD 2: SQL Injection
def get_user(username):
	query = f"SELECT * FROM users WHERE username = '{username}'"
	# Ejecutar query sin prepared statements
	return query

# VULNERABILIDAD 3: Command Injection
def execute_command(user_input):
	os.system(f"ls {user_input}")  # Vulnerable
	subprocess.call(f"cat {user_input}", shell=True)  # Vulnerable

# VULNERABILIDAD 4: Path Traversal
def read_file(filename):
	with open(f"/data/{filename}", 'r') as f:  # Vulnerable a ../../
		return f.read()

# VULNERABILIDAD 5: Insecure Deserialization
def deserialize_data(data):
	return pickle.loads(data)  # Vulnerable
	return yaml.load(data)  # Vulnerable

# VULNERABILIDAD 6: XSS
@app.route('/search')
def search():
	query = request.args.get('q', '')
	return f"<h1>Resultados para: {query}</h1>"  # XSS reflejado

# VULNERABILIDAD 7: SSRF
@app.route('/fetch')
def fetch_url():
	url = request.args.get('url', '')
	import requests
	response = requests.get(url)  # Vulnerable a SSRF
	return response.text

# VULNERABILIDAD 8: Open Redirect
@app.route('/redirect')
def redirect_user():
	url = request.args.get('url', '/')
	return redirect(url)  # Vulnerable

# VULNERABILIDAD 9: Insecure Random
def generate_token():
	return random.randint(1000, 9999)  # No criptográfico

def generate_session_id():
	return random.choice(['a', 'b', 'c'])  # No seguro

# VULNERABILIDAD 10: Sensitive Logging
import logging
logger = logging.getLogger(__name__)

def login(username, password):
	logger.info(f"Login attempt: {username}, {password}")  # Logging de password
	return True

# VULNERABILIDAD 11: Mass Assignment
class User:
	def update(self, data):
		self.__dict__.update(data)  # Vulnerable a mass assignment

# VULNERABILIDAD 12: Template Injection
@app.route('/render')
def render_template():
	template = request.args.get('template', '')
	return render_template_string(template)  # SSTI vulnerable

# VULNERABILIDAD 13: File Upload (simulado)
def save_uploaded_file(file):
	filename = file.filename
	file.save(f"uploads/{filename}")  # Sin validación

if __name__ == '__main__':
	app.run(debug=True)

