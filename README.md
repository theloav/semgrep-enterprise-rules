# semgrep-enterprise-rules

> Production-grade Semgrep rules targeting real vulnerability classes — with
> test fixtures, a CI pipeline, and a blog post explaining each rule.

[![Semgrep Validate](https://github.com/theloav/semgrep-enterprise-rules/actions/workflows/validate.yaml/badge.svg)](https://github.com/theloav/semgrep-enterprise-rules/actions/workflows/validate.yaml)

---

## What this is

Every AppSec team eventually asks: *"Can you write detection content?"*

This repo is the answer. Six Semgrep rules targeting vulnerability classes that
appear in real CVEs and bug bounty reports. Each rule ships with:

- **True-positive fixtures** (`tests/`) — code the rule *should* fire on
- **False-positive fixtures** (`tests/`) — safe code the rule *should not* fire on
- **A blog post** (`docs/`) — explaining the vuln class, how the rule catches it,
  and how to fix it
- **A demo app** (`demo/app.py`) — intentionally vulnerable Flask app that
  produces real findings when you run Semgrep against it

---

## Rule coverage

| Rule file | Vulnerability class | CWE | Severity | Blog post |
|-----------|--------------------|----|---------|-----------|
| `rules/ssrf.yaml` | Server-Side Request Forgery | CWE-918 | ERROR | [ssrf.md](docs/ssrf.md) |
| `rules/jwt-none.yaml` | JWT None Algorithm / missing sig verification | CWE-347 | ERROR | [jwt-none.md](docs/jwt-none.md) |
| `rules/deserialization.yaml` | Unsafe Deserialization (pickle, yaml, marshal) | CWE-502 | ERROR | [deserialization.md](docs/deserialization.md) |
| `rules/hardcoded-secrets.yaml` | Hardcoded credentials & keys | CWE-798 | ERROR | [hardcoded-secrets.md](docs/hardcoded-secrets.md) |
| `rules/file-upload.yaml` | Unsafe File Uploads (no ext check, path traversal) | CWE-434 | ERROR | [file-upload.md](docs/file-upload.md) |
| `rules/sqli.yaml` | SQL Injection (format strings, concat, Django raw, SA text) | CWE-89 | ERROR | [sqli.md](docs/sqli.md) |
| `rules/command-injection.yaml` | Command Injection (os.system, subprocess shell=True, eval) | CWE-78/95 | ERROR | [command-injection.md](docs/command-injection.md) |

---

## Quick start

```bash
# Install Semgrep
pip install semgrep

# Clone this repo
git clone https://github.com/theloav/semgrep-enterprise-rules
cd semgrep-enterprise-rules

# Run all rules against the demo app
semgrep --config rules/ demo/app.py

# Run rules against your own codebase
semgrep --config rules/ /path/to/your/app

# Run the test suite (validates TP/FP fixtures)
semgrep --test --config rules/ tests/
```

---

## Repository structure

```
semgrep-enterprise-rules/
├── rules/                   # Semgrep YAML rule files
│   ├── ssrf.yaml
│   ├── jwt-none.yaml
│   ├── deserialization.yaml
│   ├── hardcoded-secrets.yaml
│   ├── file-upload.yaml
│   ├── sqli.yaml
│   └── command-injection.yaml
├── tests/                   # True-positive and false-positive fixtures
│   ├── ssrf_test.py
│   ├── jwt_none_test.py
│   ├── deserialization_test.py
│   ├── hardcoded_secrets_test.py
│   ├── file_upload_test.py
│   ├── sqli_test.py
│   └── command_injection_test.py
├── docs/                    # One blog post per rule
│   ├── ssrf.md              # Full write-up (template for others)
│   ├── jwt-none.md
│   ├── deserialization.md
│   ├── hardcoded-secrets.md
│   ├── file-upload.md
│   ├── sqli.md
│   └── command-injection.md
├── demo/
│   ├── app.py               # Intentionally vulnerable Flask app
│   └── requirements.txt
└── .github/workflows/
    └── validate.yaml        # CI: validate syntax, run tests, show findings
```

---

## CI pipeline

On every PR and push to main, the GitHub Actions workflow:

1. **Validates** every rule file with `semgrep --validate`
2. **Tests** all rules against fixtures with `semgrep --test`
3. **Runs** the rules against `demo/app.py` and prints findings to the job summary
4. **Lints** YAML with `yamllint`

---

## Using these rules in your CI

```yaml
# .github/workflows/sast.yaml
- name: Run enterprise Semgrep rules
  uses: semgrep/semgrep-action@v1
  with:
    config: >-
      https://raw.githubusercontent.com/theloav/semgrep-enterprise-rules/main/rules/ssrf.yaml
      https://raw.githubusercontent.com/theloav/semgrep-enterprise-rules/main/rules/sqli.yaml
      https://raw.githubusercontent.com/theloav/semgrep-enterprise-rules/main/rules/jwt-none.yaml
```

Or reference the whole ruleset:

```bash
semgrep --config https://github.com/theloav/semgrep-enterprise-rules/tree/main/rules
```

---

## Adding new rules

1. Create `rules/<vuln-class>.yaml` following the existing format
2. Add fixture file `tests/<vuln_class>_test.py` with `# ruleid:` and `# ok:` comments
3. Write `docs/<vuln-class>.md` explaining the vuln and how the rule catches it
4. Open a PR — CI will validate automatically

---

## Author

**Loav** — AppSec engineer focused on detection engineering, LLM security, and
building tools that make vulnerability finding systematic rather than accidental.

- GitHub: [@theloav](https://github.com/theloav)
- Blog posts for each rule linked in the coverage table above

---

## Licence

MIT. Use these rules freely in your own pipelines.
