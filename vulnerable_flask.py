#!/usr/bin/env python3
"""
Intentionally vulnerable Flask application for CodeQL scanning practice.
For educational / testing purposes only. Do NOT deploy to production.

Vulnerabilities included (see inline comments in code):
 - SQL Injection
 - Command Injection
 - Insecure File Upload
 - Insecure Deserialization (pickle)
 - Use of eval on user input
 - Hardcoded credentials / secrets
 - Weak password hashing (MD5)
 - Debug mode exposed
 - Shell=True subprocess usage
 - Sensitive data logged in plaintext
"""

from flask import Flask, request, redirect, send_file, abort
import sqlite3
import os
import hashlib
import pickle
import subprocess

# Hardcoded credentials and secrets (vulnerability)
ADMIN_USER = 'admin'
ADMIN_PASS = 'password123'  # hardcoded password
JWT_SECRET = 'my_super_secret_key'  # secret in source

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = '/tmp/uploads'
app.config['DEBUG'] = True  # Debug mode enabled (vulnerability)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize a tiny SQLite DB (no parameterization used later on purpose)
DB_PATH = '/tmp/vuln_app.db'
conn = sqlite3.connect(DB_PATH)
with conn:
    conn.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT
    )
    ''')
    # Insert a user with weak MD5 hashed password
    try:
        pw = hashlib.md5('secret'.encode()).hexdigest()
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('testuser', '%s')" % pw)
    except Exception:
        pass
conn.close()

@app.route('/')
def index():
    return "<h1>Vulnerable App for CodeQL Scanning</h1>\n<p>Try endpoints: /login, /upload, /cmd, /deserialize, /eval</p>"

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return '''
            <form method="post">
              Username: <input name="username"><br>
              Password: <input name="password" type="password"><br>
              <input type="submit">
            </form>
        '''
    username = request.form.get('username', '')
    password = request.form.get('password', '')

    # Vulnerable SQL query (SQL Injection) - DO NOT use string formatting for SQL
    # This is intentionally insecure for testing.
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    query = "SELECT password_hash FROM users WHERE username = '%s'" % username
    cur.execute(query)
    row = cur.fetchone()
    conn.close()

    pw_hash = hashlib.md5(password.encode()).hexdigest()  # weak hashing
    if row and row[0] == pw_hash:
        return 'Logged in as %s' % username
    else:
        return 'Invalid credentials', 401

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'GET':
        return '''
            <form method="post" enctype="multipart/form-data">
              File: <input type="file" name="file"><br>
              <input type="submit">
            </form>
        '''
    f = request.files.get('file')
    if not f:
        return 'No file', 400

    # Insecure file handling: use filename directly (path traversal risk and no validation)
    filename = f.filename
    save_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    f.save(save_path)

    # Dangerous: execute uploaded file if it is a script (command injection / RCE risk)
    # This subprocess call uses shell=True and takes user-controlled filename.
    try:
        subprocess.Popen('bash %s &' % save_path, shell=True)
    except Exception as e:
        return 'Error executing file: %s' % str(e), 500

    return 'File uploaded and executed (simulated)'

@app.route('/cmd')
def cmd():
    # Command injection endpoint: takes "cmd" parameter and runs it unsafely
    user_cmd = request.args.get('cmd', '')
    if not user_cmd:
        return 'Provide ?cmd=...'

    # WARNING: insecure execution of user-supplied input
    output = subprocess.getoutput(user_cmd)
    return '<pre>%s</pre>' % output

@app.route('/deserialize', methods=['POST'])
def deserialize():
    # Insecure deserialization endpoint: loads pickled data from request body
    data = request.get_data()
    try:
        obj = pickle.loads(data)  # unsafe
        return 'Deserialized: %s' % str(obj)
    except Exception as e:
        return 'Failed to deserialize: %s' % str(e), 400

@app.route('/eval', methods=['POST'])
def do_eval():
    # Evaluates arbitrary Python expressions from user input (unsafe)
    expr = request.form.get('expr', '')
    try:
        result = eval(expr)  # extremely unsafe
        return 'Result: %s' % str(result)
    except Exception as e:
        return 'Evaluation error: %s' % str(e), 400

@app.route('/config')
def config():
    # Endpoint that leaks sensitive data (hardcoded creds)
    # This simulates accidental info leak via a debug endpoint.
    return {
        'admin_user': ADMIN_USER,
        'admin_pass': ADMIN_PASS,
        'jwt_secret': JWT_SECRET
    }

if __name__ == '__main__':
    # Run the Flask app in debug mode; do not do this in production.
    app.run(host='0.0.0.0', port=5000, debug=app.config['DEBUG'])
