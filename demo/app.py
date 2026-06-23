"""
demo/app.py — Intentionally Vulnerable Flask Application
=========================================================
This app exists solely to demonstrate that every semgrep rule in rules/
fires on real code. DO NOT deploy this application.

Each route contains one or more deliberate vulnerabilities.
Run:  semgrep --config ../rules/ app.py
"""

import os
import pickle
import sqlite3
import subprocess
import yaml
import jwt
import requests
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute(
    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
)
DB.execute("INSERT INTO users VALUES (1, 'admin', 'hunter2')")
DB.commit()


# ── 1. SQL Injection ──────────────────────────────────────────────────────────

@app.route("/user")
def get_user():
    """
    VULN: sqli-string-format-in-query
    Try: /user?id=1 OR 1=1--
    """
    user_id = request.args.get("id", "")
    # ruleid: sqli-string-format-in-query
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    cur = DB.execute(query)
    row = cur.fetchone()
    return jsonify({"user": row})


@app.route("/search")
def search():
    """
    VULN: sqli-string-concat-in-query
    Try: /search?q=' OR '1'='1
    """
    term = request.args.get("q", "")
    # ruleid: sqli-string-concat-in-query
    cur = DB.execute("SELECT * FROM users WHERE username = '" + term + "'")
    return jsonify({"results": cur.fetchall()})


# ── 2. SSRF ───────────────────────────────────────────────────────────────────

@app.route("/fetch")
def fetch():
    """
    VULN: ssrf-requests-user-controlled-url
    Try: /fetch?url=http://169.254.169.254/latest/meta-data/
    """
    url = request.args.get("url", "")
    # ruleid: ssrf-requests-user-controlled-url
    resp = requests.get(url, timeout=5)
    return resp.text


@app.route("/webhook", methods=["POST"])
def webhook():
    """
    VULN: ssrf-user-url-from-request
    Try: POST /webhook  {"callback": "http://internal-service/admin"}
    """
    callback = request.json.get("callback", "")
    # ruleid: ssrf-requests-user-controlled-url
    requests.post(callback, json={"event": "done"})
    return "ok"


# ── 3. Unsafe Deserialization ─────────────────────────────────────────────────

@app.route("/load-session", methods=["POST"])
def load_session():
    """
    VULN: unsafe-pickle-from-request
    Send a crafted pickle payload to get RCE.
    """
    # ruleid: unsafe-pickle-from-request
    obj = pickle.loads(request.data)
    return jsonify({"session": str(obj)})


@app.route("/load-config", methods=["POST"])
def load_config():
    """
    VULN: unsafe-yaml-load
    Send !!python/object/apply:os.system ['id'] as YAML body.
    """
    raw = request.data.decode()
    # ruleid: unsafe-yaml-load
    cfg = yaml.load(raw)
    return jsonify({"config": cfg})


# ── 4. JWT None Algorithm ─────────────────────────────────────────────────────

# ruleid: hardcoded-generic-api-key
SECRET_KEY = "super-secret-jwt-key"


@app.route("/token-verify")
def verify_token():
    """
    VULN: jwt-none-algorithm
    Send a JWT with alg:none and any claims you like.
    """
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    # ruleid: jwt-none-algorithm
    payload = jwt.decode(token, SECRET_KEY, algorithms=["none"])
    return jsonify(payload)


@app.route("/token-issue")
def issue_token():
    """
    VULN: jwt-hardcoded-secret
    Secret is in source — trivially extractable.
    """
    # ruleid: jwt-hardcoded-secret
    token = jwt.encode({"user": "admin", "role": "superuser"}, "hardcoded-secret")
    return jsonify({"token": token})


# ── 5. Unsafe File Upload ─────────────────────────────────────────────────────

UPLOAD_DIR = "/tmp/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


@app.route("/upload", methods=["POST"])
def upload():
    """
    VULN: unsafe-file-upload-no-extension-check + unsafe-file-upload-path-traversal
    Upload a .py or .php file; use ../../../etc/cron.d/backdoor as filename.
    """
    f = request.files["file"]
    # ruleid: unsafe-file-upload-path-traversal
    dest = os.path.join(UPLOAD_DIR, f.filename)
    # ruleid: unsafe-file-upload-no-extension-check
    f.save(dest)
    return jsonify({"saved": dest})


# ── 6. Hardcoded Secrets ──────────────────────────────────────────────────────

# ruleid: hardcoded-aws-access-key
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
# ruleid: hardcoded-aws-secret-key
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


@app.route("/aws-debug")
def aws_debug():
    """Leaks the hardcoded AWS key in a JSON response for good measure."""
    return jsonify({"key": AWS_ACCESS_KEY_ID})


# ── 7. Command Injection ──────────────────────────────────────────────────────

@app.route("/ping")
def ping():
    """
    VULN: command-injection-os-system
    Try: /ping?host=127.0.0.1; cat /etc/passwd
    """
    host = request.args.get("host", "127.0.0.1")
    # ruleid: command-injection-os-system
    os.system("ping -c 1 " + host)
    return jsonify({"host": host})


@app.route("/run", methods=["POST"])
def run_script():
    """
    VULN: command-injection-subprocess-shell
    Try: POST /run  {"script": "id; whoami"}
    """
    script = request.json.get("script", "")
    # ruleid: command-injection-subprocess-shell
    result = subprocess.run(script, shell=True, capture_output=True, text=True)
    return jsonify({"output": result.stdout})


@app.route("/calc")
def calc():
    """
    VULN: command-injection-eval
    Try: /calc?expr=__import__('os').system('id')
    """
    expr = request.args.get("expr", "1+1")
    # ruleid: command-injection-eval
    return jsonify({"result": eval(expr)})


if __name__ == "__main__":
    print("[!] WARNING: This is an intentionally vulnerable demo app.")
    print("[!] Do not run in production or expose to the network.")
    app.run(debug=True, host="127.0.0.1", port=5001)
