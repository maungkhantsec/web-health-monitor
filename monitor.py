#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 5: Added optional security header check (--check-headers)
"""

import argparse
import sys
import socket
import ssl
from datetime import datetime, timezone
import requests


# Security headers we inspect, with expected values for "good" config
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS (force HTTPS)",
    "Content-Security-Policy": "CSP (mitigate XSS)",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Referrer info control",
    "Permissions-Policy": "Browser feature control",
}


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Web Platform Health & Link Monitor"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="Single target URL to check")
    group.add_argument("--file", help="File containing URLs, one per line")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--check-cert", action="store_true",
                        help="Also check TLS certificate")
    parser.add_argument("--check-headers", action="store_true",
                        help="Also check security headers")
    return parser.parse_args()


def get_hostname(url):
    """Extract hostname from a URL string."""
    if "://" not in url:
        return None
    after_scheme = url.split("://", 1)[1]
    host = after_scheme.split("/", 1)[0]
    host = host.split(":", 1)[0]
    return host or None


def get_certificate_info(hostname, port=443, timeout=10):
    """Fetch TLS certificate details for a hostname."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
    subject = dict(x[0] for x in cert['subject'])
    issuer = dict(x[0] for x in cert['issuer'])
    fmt = "%b %d %H:%M:%S %Y %Z"
    not_before = datetime.strptime(cert['notBefore'], fmt).replace(tzinfo=timezone.utc)
    not_after = datetime.strptime(cert['notAfter'], fmt).replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days
    return {
        "subject_cn": subject.get('commonName', 'N/A'),
        "issuer_cn": issuer.get('commonName', 'N/A'),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": days_left,
    }


def print_certificate_info(url, timeout):
    """Extract and print certificate info for the given URL's host."""
    hostname = get_hostname(url)
    if not hostname:
        print("  Certificate: SKIPPED (could not parse hostname)")
        return
    try:
        info = get_certificate_info(hostname, timeout=timeout)
    except ssl.SSLError as e:
        print(f"  Certificate: ERROR (SSL) - {e}")
        return
    except socket.timeout:
        print(f"  Certificate: ERROR (timeout after {timeout}s)")
        return
    except Exception as e:
        print(f"  Certificate: ERROR - {type(e).__name__}: {e}")
        return
    print(f"  Certificate subject:  {info['subject_cn']}")
    print(f"  Certificate issuer:   {info['issuer_cn']}")
    print(f"  Certificate expires:  {info['not_after']}")
    print(f"  Days until expiry:    {info['days_left']}")
    if info['days_left'] < 0:
        print("  WARNING: Certificate has EXPIRED")
    elif info['days_left'] < 30:
        print(f"  WARNING: Certificate expires in {info['days_left']} days")


def evaluate_header(name, value):
    """Return (status, note) for a security header value."""
    if value is None:
        return ("MISSING", "")
    # Simple heuristics for common weak values
    if name == "X-Frame-Options":
        if value.upper() in ("DENY", "SAMEORIGIN"):
            return ("PRESENT", "")
        return ("WEAK", f"unexpected value: {value}")
    if name == "X-Content-Type-Options":
        if value.lower() == "nosniff":
            return ("PRESENT", "")
        return ("WEAK", f"expected 'nosniff', got: {value}")
    if name == "Strict-Transport-Security":
        if "max-age" not in value.lower():
            return ("WEAK", "missing max-age")
        return ("PRESENT", "")
    if name == "Content-Security-Policy":
        if "unsafe-inline" in value or "unsafe-eval" in value:
            return ("WEAK", "contains unsafe-inline or unsafe-eval")
        return ("PRESENT", "")
    return ("PRESENT", "")


def print_security_headers(response):
    """Evaluate and print security headers from a requests response."""
    print("  Security Headers:")
    for header, description in SECURITY_HEADERS.items():
        value = response.headers.get(header)
        status, note = evaluate_header(header, value)
        line = f"    {header}: {status}"
        if note:
            line += f" ({note})"
        if status == "PRESENT" and value:
            # Truncate long values (e.g., CSP) for readability
            short = value if len(value) <= 80 else value[:77] + "..."
            line += f" - {short}"
        print(line)


def check_single_url(url, timeout, check_cert=False, check_headers=False):
    """Check one URL. Returns True on success, False on failure."""
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.Timeout:
        print(f"ERROR: Request timed out after {timeout} seconds")
        return False
    except requests.exceptions.ConnectionError:
        print("ERROR: Connection failed (DNS or network issue)")
        return False
    except requests.exceptions.MissingSchema:
        print("ERROR: Invalid URL (missing http:// or https://)")
        return False
    except requests.exceptions.SSLError as e:
        print(f"ERROR: SSL certificate error - {e}")
        return False
    except requests.exceptions.RequestException as e:
        print(f"ERROR: Request failed: {e}")
        return False

    elapsed_seconds = response.elapsed.total_seconds()
    print(f"URL:            {url}")
    print(f"Status Code:    {response.status_code}")
    print(f"Response Time:  {elapsed_seconds:.3f} seconds")
    print(f"Final URL:      {response.url}")
    print(f"Redirects:      {len(response.history)}")

    if check_cert:
        print_certificate_info(url, timeout)
    if check_headers:
        print_security_headers(response)
    return True


def load_urls_from_file(file_path):
    """Read URLs from a file, skipping empty lines and # comments."""
    try:
        with open(file_path, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")
        return None
    urls = []
    for line in lines:
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        urls.append(url)
    return urls


def check_from_file(file_path, timeout, check_cert=False, check_headers=False):
    """Check every URL in the file. Returns True if all succeeded."""
    urls = load_urls_from_file(file_path)
    if urls is None:
        return False
    if not urls:
        print(f"ERROR: No URLs found in {file_path}")
        return False
    print(f"Loaded {len(urls)} URL(s) from {file_path}\n")
    success_count = 0
    fail_count = 0
    for i, url in enumerate(urls, start=1):
        print(f"[{i}/{len(urls)}] Checking: {url}")
        if check_single_url(url, timeout, check_cert=check_cert, check_headers=check_headers):
            success_count += 1
        else:
            fail_count += 1
        print()
    print(f"Summary: {success_count} succeeded, {fail_count} failed")
    return fail_count == 0


def main():
    """Entry point of the script."""
    args = parse_arguments()
    if args.url:
        success = check_single_url(args.url, args.timeout,
                                   check_cert=args.check_cert,
                                   check_headers=args.check_headers)
    else:
        success = check_from_file(args.file, args.timeout,
                                  check_cert=args.check_cert,
                                  check_headers=args.check_headers)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
