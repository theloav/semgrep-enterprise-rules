import os
import subprocess
from flask import request

# ── os.system / os.popen ──────────────────────────────────────────────────────

# ruleid: command-injection-os-system
def ping_host(host):
    os.system("ping -c 1 " + host)

# ruleid: command-injection-os-system
def read_file(filename):
    return os.popen("cat " + filename).read()

# ruleid: command-injection-os-system
def run_from_request():
    cmd = request.args.get("cmd")
    os.system(cmd)

# ok: command-injection-os-system
def static_list():
    os.system("ls -la /var/log")

# ok: command-injection-os-system
def static_health():
    os.popen("uptime")

# ── subprocess shell=True ─────────────────────────────────────────────────────

# ruleid: command-injection-subprocess-shell
def run_user_script(script):
    subprocess.run(script, shell=True)

# ruleid: command-injection-subprocess-shell
def check_host(host):
    subprocess.check_output(f"ping -c 1 {host}", shell=True)

# ruleid: command-injection-subprocess-shell
def popen_shell(cmd):
    subprocess.Popen(cmd, shell=True)

# ok: command-injection-subprocess-shell
def run_safe(filename):
    subprocess.run(["cat", filename], check=True)

# ok: command-injection-subprocess-shell
def check_safe(host):
    subprocess.check_output(["ping", "-c", "1", host])

# ── eval ─────────────────────────────────────────────────────────────────────

# ruleid: command-injection-eval
def evaluate(expr):
    return eval(expr)

# ruleid: command-injection-eval
def eval_from_request():
    code = request.args.get("expr")
    return eval(code)

# ok: command-injection-eval
def safe_literal(data):
    import ast
    return ast.literal_eval(data)
