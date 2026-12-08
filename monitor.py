#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 4: Added optional TLS certificate check (--check-cert)
"""

import argparse
import sys
import socket
import ssl
from datetime import datetime, timezone
import requests


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Web Platform Health & Link Monitor"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--url",
        help="Single target URL to check (e.g., https://example.com)"
    )
    group.add_argument(
        "--file",
        help="File containing URLs, one per line (comments with # are skipped)"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)"
    )
    parser.add_argument(
        "--check-cert",
        action="store_true",
        help="Also check TLS certificate (expiry, issuer, subject)"
    )
    return parser.parse_args()


def get_hostname(url):
    """Extract hostname from a URL string (e.g., 'https://a.com/x' -> 'a.com')."""
    # Minimal parsing without urllib to keep this beginner-friendly
    if "://" not in url:
        return None
    after_scheme = url.split("://", 1)[1]
    host = after_scheme.split("/", 1)[0]
    # Strip port if present (e.g., 'a.com:443')
    host = host.split(":", 1)[0]
    return host or None


def get_certificate_info(hostname, port=443, timeout=10):
    """Fetch TLS certificate details for a hostname.
    Returns a dict, or raises an exception on failure.
    """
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


def check_single_url(url, timeout, check_cert=False):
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
        if not url:
            continue
        if url.startswith("#"):
            continue
        urls.append(url)
    return urls


def check_from_file(file_path, timeout, check_cert=False):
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
        if check_single_url(url, timeout, check_cert=check_cert):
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
        success = check_single_url(args.url, args.timeout, check_cert=args.check_cert)
    else:
        success = check_from_file(args.file, args.timeout, check_cert=args.check_cert)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
