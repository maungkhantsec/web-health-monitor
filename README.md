# Web Platform Health & Link Monitor

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Termux-lightgrey)]()

A Python CLI tool for monitoring website health, HTTP status codes, response times, redirects, SSL/TLS certificates, security headers, and content keywords. Designed for site reliability engineers, security analysts, and DevSecOps workflows that need fast, scriptable visibility into web platform health.

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Linux (Ubuntu / Debian)](#linux-ubuntu--debian)
  - [macOS](#macos)
  - [Windows](#windows)
  - [Termux (Android)](#termux-android)
- [Usage](#usage)
- [Options Reference](#options-reference)
- [Example Output](#example-output)
- [Exit Codes](#exit-codes)
- [Testing](#testing)
- [Security Considerations](#security-considerations)
- [Project Structure](#project-structure)
- [License](#license)

---

## Features

- **HTTP Health Checks** — status code, response time, redirects, final URL.
- **Robust Error Handling** — timeouts, DNS failures, invalid URLs, and SSL errors are reported cleanly without crashing.
- **Batch Mode** — check many URLs from a text file with `#` comment support.
- **TLS Certificate Inspection** — subject, issuer, expiry date, and days until expiry.
- **Security Header Audit** — evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Keyword / Content Checks** — verifies expected text appears in the response body (case-insensitive).
- **Reporting** — human-readable terminal output plus optional JSON (machine-readable) and Markdown (human-readable) reports.
- **CI/CD Friendly** — returns meaningful exit codes (`0` success, `1` failure).

---

## Requirements

- **Python** 3.8 or higher
- **pip** (bundled with Python)
- **`requests`** library (installed via pip)

---

## Installation

> All platforms follow the same pattern: clone → create a virtual environment → install dependencies.

### Linux (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git

git clone https://github.com/maungkhantsec/web-health-monitor.git
cd web-health-monitor

python3 -m venv .venv
source .venv/bin/activate
pip install requests
```

### macOS

```bash
# Install Python via Homebrew if not already present
brew install python git

git clone https://github.com/maungkhantsec/web-health-monitor.git
cd web-health-monitor

python3 -m venv .venv
source .venv/bin/activate
pip install requests
```

### Windows

```powershell
# Install Python from https://www.python.org/ (ensure "Add to PATH" is checked)
# Install Git from https://git-scm.com/

git clone https://github.com/maungkhantsec/web-health-monitor.git
cd web-health-monitor

python -m venv .venv
.venv\Scripts\activate
pip install requests
```

### Termux (Android)

```bash
# Install Termux from F-Droid (recommended over the Play Store build)
pkg update && pkg upgrade -y
pkg install -y python git

git clone https://github.com/maungkhantsec/web-health-monitor.git
cd web-health-monitor

pip install requests
```

> **Note for Termux:** A virtual environment is optional but recommended for consistency. If you skip it, `pip install --user requests` works as well.

---

## Usage

### 1. Single URL check

```bash
python monitor.py --url https://example.com
```

### 2. Full security audit (certificate + headers)

```bash
python monitor.py --url https://example.com --check-cert --check-headers
```

### 3. Batch mode from a file

Create `targets.txt`:

```text
# Production endpoints
https://www.google.com
https://github.com

# Test environment
https://example.com
```

Run:

```bash
python monitor.py --file targets.txt --check-cert --check-headers
```

### 4. Keyword content verification

```bash
python monitor.py --url https://github.com/login --expect "Sign in"
```

### 5. Generate reports

```bash
# JSON only
python monitor.py --url https://example.com --report-json report.json

# Markdown only
python monitor.py --file targets.txt --report-md report.md

# Both at once
python monitor.py --file targets.txt --check-cert --check-headers \
  --report-json report.json --report-md report.md
```

---

## Options Reference

| Option | Description | Default |
|--------|-------------|---------|
| `--url URL` | Single target URL to check | — |
| `--file FILE` | File containing URLs (one per line; `#` starts a comment) | — |
| `--timeout SECONDS` | Per-request timeout in seconds | `10` |
| `--check-cert` | Inspect the TLS certificate (subject, issuer, expiry) | off |
| `--check-headers` | Audit common HTTP security headers | off |
| `--expect KEYWORD` | Verify keyword appears in the response body (case-insensitive) | — |
| `--report-json FILE` | Write a JSON report to the given path | — |
| `--report-md FILE` | Write a Markdown report to the given path | — |

> `--url` and `--file` are mutually exclusive; exactly one is required.

---

## Example Output

```text
URL:            https://www.google.com
Status Code:    200
Response Time:  0.376 seconds
Final URL:      https://www.google.com/
Redirects:      0
  Keyword 'Google' found: True
  Certificate subject:  www.google.com
  Certificate issuer:   WE2
  Certificate expires:  2027-01-26T08:29:36+00:00
  Days until expiry:    48
  Security Headers:
    Strict-Transport-Security: MISSING
    Content-Security-Policy: MISSING
    X-Frame-Options: PRESENT - SAMEORIGIN
    X-Content-Type-Options: MISSING
    Referrer-Policy: MISSING
    Permissions-Policy: MISSING
```

A sample Markdown report:

```markdown
# Web Platform Health Report

Generated: 2026-12-08T13:03:30.410006+00:00
Tool version: 0.7

## Summary

- Total URLs: 1
- Succeeded: 1
- Failed: 0

## Results

| # | URL | Status | Time (s) | Notes |
|---|-----|--------|----------|-------|
| 1 | https://www.google.com | 200 | 0.318 | 0 redirect(s); keyword 'Google' found |
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | All checks succeeded |
| `1` | One or more checks failed (timeout, invalid URL, missing keyword, SSL error, etc.) |

These codes make the tool easy to integrate into shell scripts and CI pipelines.

---

## Testing

The project uses [`pytest`](https://docs.pytest.org/) for unit tests covering the pure-function layer (`get_hostname`, `evaluate_header`, `check_keyword`, `load_urls_from_file`).

```bash
# Install pytest in your virtual environment
pip install pytest

# Run the full test suite
pytest -v

# Run a subset of tests by keyword
pytest -v -k "hostname"
```

Expected output:

```text
==================== 14 passed in 0.06s ====================
```

---

## Security Considerations

- **TLS verification is enabled by default.** The `requests` library validates certificates unless explicitly disabled — this project does **not** disable it.
- **No secrets are committed.** The repository's `.gitignore` excludes `.env`, `.venv/`, `__pycache__/`, and `.pytest_cache/`.
- **Read-only checks.** The tool performs only `GET` requests and never modifies remote state.
- **Respect target policies.** Only run this tool against sites you own or have explicit permission to test.

---

## Project Structure

```text
web-health-monitor/
├── monitor.py          # Main CLI application
├── test_monitor.py     # Unit tests (pytest)
├── targets.txt         # Example URL list for batch mode
├── README.md           # This document
├── .gitignore          # Excludes venv, caches, and .env
└── .venv/              # Local virtual environment (not committed)
```

---



## License

This project is licensed under the **MIT License**. See the `LICENSE` file for details.

---

## Author

**Maung Khant** — [@maungkhantsec](https://github.com/maungkhantsec)

Built this project as a hands-on way to explore how web monitoring actually works — from the TLS handshake and certificate validation to HTTP security headers and the DevSecOps practices that keep services healthy. Every module is small, commented, and tested so that I (and anyone else learning) can trace each step and understand what happens under the hood.