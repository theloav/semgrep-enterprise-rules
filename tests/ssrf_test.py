import requests
import urllib.request
import httpx
from flask import request as flask_request

# ruleid: ssrf-requests-user-controlled-url
def fetch_url_bad(url):
    return requests.get(url)

# ruleid: ssrf-requests-user-controlled-url
def proxy_bad(target):
    resp = requests.post(target, json={"key": "val"})
    return resp.text

# ruleid: ssrf-user-url-from-request
def webhook_handler():
    url = flask_request.args.get("callback_url")
    return requests.get(url)

# ruleid: ssrf-requests-user-controlled-url
def fetch_httpx(url):
    return httpx.get(url)

# ok: ssrf-requests-user-controlled-url
def fetch_static():
    return requests.get("https://api.example.com/v1/status")

# ok: ssrf-requests-user-controlled-url
def ping_health():
    return requests.post("https://internal.svc/health", timeout=2)

# ok: ssrf-requests-user-controlled-url
def get_hardcoded():
    return httpx.get("https://cdn.example.com/asset.js")
