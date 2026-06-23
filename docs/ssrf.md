# Detecting SSRF with Semgrep: Writing Rules That Catch Real Bugs

> **TL;DR** — Server-Side Request Forgery lets attackers make your server perform
> HTTP requests on their behalf — to internal services, cloud metadata endpoints,
> or arbitrary internet hosts. This post explains how the vulnerability works and
> walks through the Semgrep rule we wrote to catch it automatically at PR time.

---

## What Is SSRF?

Imagine your application has a feature that fetches a URL the user provides —
a webhook endpoint, an image to resize, a feed to parse. The code looks like:

```python
url = request.args.get("url")
resp = requests.get(url)
return resp.text
```

Now imagine an attacker supplies:

```
http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

On AWS (and equivalently on GCP/Azure), that returns the IAM credentials attached
to the EC2 instance — full access keys, session tokens, the lot. In five minutes
the attacker has credentials that let them exfiltrate your S3 buckets, spin up
crypto miners, or pivot to other internal services.

This is **Server-Side Request Forgery (SSRF)** — OWASP A10:2021, CWE-918.

### What attackers target

| Target | Example URL |
|--------|-------------|
| AWS IMDS v1 | `http://169.254.169.254/latest/meta-data/` |
| GCP metadata | `http://metadata.google.internal/computeMetadata/v1/` |
| Internal services | `http://internal-db:5432/` |
| localhost admin panels | `http://127.0.0.1:9200/_cat/indices` (Elasticsearch) |
| File reads (some libs) | `file:///etc/passwd` |

SSRF vulnerabilities are high-severity because they bypass network-level controls —
the request comes from inside your infrastructure.

---

## Why Static Analysis Catches This Class of Bug Well

SSRF has a clear, identifiable pattern:

1. User-controlled data enters the application via a request parameter
2. That data flows (sometimes through one or two variable assignments) into an HTTP
   client call (`requests.get`, `httpx.post`, `urllib.urlopen`, etc.)
3. The result is returned or used without restricting which hosts are reachable

This **source → sink** flow is exactly what taint analysis and pattern matching
are built for. Semgrep can identify the sink (the HTTP call) and flag every
call site where the argument is not a string literal — catching cases where
a variable (potentially user-controlled) is used as the URL.

---

## The Rule

The rule lives at [`rules/ssrf.yaml`](../rules/ssrf.yaml). Here is the core pattern:

```yaml
- id: ssrf-requests-user-controlled-url
  message: >
    Potential SSRF: HTTP request with a non-literal URL. Validate and
    whitelist allowed hosts before making outbound requests.
  severity: ERROR
  languages: [python]
  patterns:
    - pattern-either:
        - pattern: requests.get($URL, ...)
        - pattern: requests.post($URL, ...)
        - pattern: requests.put($URL, ...)
        - pattern: requests.request($METHOD, $URL, ...)
        - pattern: urllib.request.urlopen($URL, ...)
        - pattern: httpx.get($URL, ...)
        - pattern: httpx.post($URL, ...)
    - pattern-not:
        - pattern: requests.get("...", ...)
        - pattern: requests.post("...", ...)
        # ... (same for all methods)
```

### How it works

**The `pattern-either` block** is the sink list — every HTTP client method we care
about. Semgrep's `$URL` metavariable matches any expression. If the argument is a
variable, the pattern matches.

**The `pattern-not` block** is the allowlist for safe calls — if the URL argument
is a string literal (`"..."` is Semgrep's ellipsis-in-a-string literal matcher),
the rule is suppressed. A hardcoded URL can't be attacker-controlled.

The second rule, `ssrf-user-url-from-request`, adds an explicit source check:

```yaml
- id: ssrf-user-url-from-request
  patterns:
    - pattern-either:
        - pattern: |
            $URL = request.args.get(...)
            ...
            requests.$METHOD($URL, ...)
        - pattern: |
            $URL = request.form.get(...)
            ...
            requests.$METHOD($URL, ...)
```

Here the `...` (Semgrep's "any statements" ellipsis) allows for code between the
assignment and the HTTP call — the pattern still fires even if there are a few
lines between the two.

---

## What It Catches (True Positives)

```python
# FIRES ✓ — URL from query parameter
def proxy(url):
    return requests.get(url)

# FIRES ✓ — URL from request arg, one line of processing between
def webhook():
    url = request.args.get("callback_url")
    log.info("Calling webhook")
    requests.post(url, json=payload)

# FIRES ✓ — httpx also covered
def fetch_avatar(avatar_url):
    return httpx.get(avatar_url)
```

## What It Doesn't Fire On (True Negatives)

```python
# SAFE ✓ — literal URL, can't be attacker-controlled
def ping_health():
    return requests.get("https://api.internal/health")

# SAFE ✓ — URL constructed from known-good base
BASE = "https://api.partner.com"
def get_resource(path):
    return requests.get(BASE + path)   # still risky but not this rule's scope
```

---

## False Positive Rate

In practice this rule has a low FP rate for two reasons:

1. Most legitimate dynamic URLs are constructed from a known base (which could be
   a separate rule for path-injection risks).
2. Internal service calls use hardcoded base URLs with dynamic paths — not
   fully-dynamic URLs from user input.

When you do get FPs, suppress with an inline comment:
```python
requests.get(url)  # nosemgrep: ssrf-requests-user-controlled-url
```
And document why (e.g. "URL comes from our own DB, not user input").

---

## How to Fix SSRF

### 1. Block metadata endpoints at the network layer
Configure your security groups / VPC firewall to block `169.254.169.254` from
application subnets. This is defence-in-depth — not a substitute for fixing the code.

### 2. Use IMDSv2
On AWS, switch to IMDSv2 which requires a PUT token exchange — simple GET requests
to the metadata endpoint no longer work.

### 3. Allowlist at the application layer

```python
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.partner.com", "cdn.example.com"}

def safe_fetch(url: str) -> requests.Response:
    parsed = urlparse(url)
    if parsed.scheme not in ("https",):
        raise ValueError("Only HTTPS allowed")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Host {parsed.hostname} not in allowlist")
    return requests.get(url, timeout=5)
```

### 4. Disable redirects

```python
requests.get(url, allow_redirects=False, timeout=5)
```

Attackers can use open redirects on trusted domains to bypass host checks.
Disabling redirects prevents that pivot.

---

## Running the Rule

```bash
# Install
pip install semgrep

# Clone this repo
git clone https://github.com/theloav/semgrep-enterprise-rules
cd semgrep-enterprise-rules

# Run against your codebase
semgrep --config rules/ssrf.yaml /path/to/your/app

# Run against the demo vulnerable app
semgrep --config rules/ssrf.yaml demo/app.py
```

Expected output against `demo/app.py`:

```
demo/app.py
  ssrf-requests-user-controlled-url
    43│    resp = requests.get(url, timeout=5)
    58│    requests.post(callback, json={"event": "done"})
```

---

## Real-World Bugs This Pattern Catches

- **Capital One breach (2019)** — SSRF against EC2 IMDS led to S3 data exfiltration
- **GitLab SSRF (CVE-2021-22214)** — Webhook URL not validated, internal services reachable
- **Confluence SSRF (CVE-2019-3395)** — Macro fetched attacker-controlled URLs

The Capital One case alone resulted in over $80M in fines and affected 100M customers.
A rule like this, running in CI, would have flagged the pattern before it shipped.

---

## Next in This Series

- [JWT None Algorithm — How "no signature" became a vulnerability class](jwt-none.md)
- [Unsafe Deserialization — Why pickle.loads(user_data) is equivalent to eval()](deserialization.md)
- [Hardcoded Secrets — What git history reveals and how to stop it](hardcoded-secrets.md)
- [Unsafe File Uploads — Extension checks, path traversal, and web shells](file-upload.md)
- [SQL Injection — Still #3 in OWASP after 20 years](sqli.md)
