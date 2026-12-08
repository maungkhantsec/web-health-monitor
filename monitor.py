#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 7: Added keyword/content check (--expect)
"""

import argparse
import sys
import socket
import ssl
import json
from datetime import datetime, timezone
import requests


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
    parser = argparse.ArgumentParser(description="Web Platform Health & Link Monitor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="Single target URL to check")
    group.add_argument("--file", help="File containing URLs, one per line")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")
    parser.add_argument("--check-cert", action="store_true", help="Also check TLS certificate")
    parser.add_argument("--check-headers", action="store_true", help="Also check security headers")
    parser.add_argument("--expect", help="Keyword that must appear in response body (case-insensitive)")
    parser.add_argument("--report-json", help="Write JSON report to this file")
    parser.add_argument("--report-md", help="Write Markdown report to this file")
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


def get_certificate_result(url, timeout):
    """Return certificate info dict, or an error dict."""
    hostname = get_hostname(url)
    if not hostname:
        return {"error": "could not parse hostname"}
    try:
        return get_certificate_info(hostname, timeout=timeout)
    except ssl.SSLError as e:
        return {"error": f"SSL error: {e}"}
    except socket.timeout:
        return {"error": f"timeout after {timeout}s"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def evaluate_header(name, value):
    """Return (status, note) for a security header value."""
    if value is None:
        return ("MISSING", "")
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


def get_headers_result(response):
    """Return dict of header_name -> {status, value, note}."""
    result = {}
    for header in SECURITY_HEADERS:
        value = response.headers.get(header)
        status, note = evaluate_header(header, value)
        result[header] = {"status": status, "value": value, "note": note}
    return result


def check_keyword(body, keyword):
    """Return True if keyword appears in body (case-insensitive)."""
    return keyword.lower() in body.lower()


def print_result(result):
    """Print a single result dict to stdout."""
    if not result["success"]:
        print(f"ERROR: {result['error']}")
        if result.get("keyword_check"):
            kc = result["keyword_check"]
            print(f"  Keyword '{kc['expected']}' found: {kc['found']}")
        return
    print(f"URL:            {result['url']}")
    print(f"Status Code:    {result['status_code']}")
    print(f"Response Time:  {result['response_time']:.3f} seconds")
    print(f"Final URL:      {result['final_url']}")
    print(f"Redirects:      {result['redirects']}")
    if result.get("keyword_check"):
        kc = result["keyword_check"]
        print(f"  Keyword '{kc['expected']}' found: {kc['found']}")
    if result.get("certificate"):
        cert = result["certificate"]
        if "error" in cert:
            print(f"  Certificate: ERROR - {cert['error']}")
        else:
            print(f"  Certificate subject:  {cert['subject_cn']}")
            print(f"  Certificate issuer:   {cert['issuer_cn']}")
            print(f"  Certificate expires:  {cert['not_after']}")
            print(f"  Days until expiry:    {cert['days_left']}")
            if cert['days_left'] < 0:
                print("  WARNING: Certificate has EXPIRED")
            elif cert['days_left'] < 30:
                print(f"  WARNING: Certificate expires in {cert['days_left']} days")
    if result.get("headers"):
        print("  Security Headers:")
        for header, info in result["headers"].items():
            line = f"    {header}: {info['status']}"
            if info["note"]:
                line += f" ({info['note']})"
            if info["status"] == "PRESENT" and info["value"]:
                short = info["value"] if len(info["value"]) <= 80 else info["value"][:77] + "..."
                line += f" - {short}"
            print(line)


def check_single_url(url, timeout, check_cert=False, check_headers=False, expect=None):
    """Check one URL. Returns a result dict."""
    result = {
        "url": url,
        "success": False,
        "status_code": None,
        "response_time": None,
        "final_url": None,
        "redirects": None,
        "error": None,
        "keyword_check": None,
        "certificate": None,
        "headers": None,
    }
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.Timeout:
        result["error"] = f"Request timed out after {timeout} seconds"
        return result
    except requests.exceptions.ConnectionError:
        result["error"] = "Connection failed (DNS or network issue)"
        return result
    except requests.exceptions.MissingSchema:
        result["error"] = "Invalid URL (missing http:// or https://)"
        return result
    except requests.exceptions.SSLError as e:
        result["error"] = f"SSL certificate error - {e}"
        return result
    except requests.exceptions.RequestException as e:
        result["error"] = f"Request failed: {e}"
        return result

    result["success"] = True
    result["status_code"] = response.status_code
    result["response_time"] = response.elapsed.total_seconds()
    result["final_url"] = response.url
    result["redirects"] = len(response.history)

    if expect:
        found = check_keyword(response.text, expect)
        result["keyword_check"] = {"expected": expect, "found": found}
        if not found:
            result["success"] = False
            result["error"] = f"Expected keyword not found: '{expect}'"

    if check_cert:
        result["certificate"] = get_certificate_result(url, timeout)
    if check_headers:
        result["headers"] = get_headers_result(response)
    return result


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


def check_from_file(file_path, timeout, check_cert=False, check_headers=False, expect=None):
    """Check every URL in the file. Returns list of result dicts."""
    urls = load_urls_from_file(file_path)
    if urls is None:
        return None
    if not urls:
        print(f"ERROR: No URLs found in {file_path}")
        return None
    print(f"Loaded {len(urls)} URL(s) from {file_path}\n")
    results = []
    for i, url in enumerate(urls, start=1):
        print(f"[{i}/{len(urls)}] Checking: {url}")
        result = check_single_url(url, timeout, check_cert=check_cert, check_headers=check_headers, expect=expect)
        results.append(result)
        print_result(result)
        print()
    success_count = sum(1 for r in results if r["success"])
    fail_count = len(results) - success_count
    print(f"Summary: {success_count} succeeded, {fail_count} failed")
    return results


def write_json_report(results, filepath):
    """Write a JSON report to filepath."""
    total = len(results)
    succeeded = sum(1 for r in results if r["success"])
    failed = total - succeeded

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool_version": "0.7",
        "summary": {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
        },
        "results": results,
    }

    with open(filepath, "w") as f:
        json.dump(report, f, indent=2)
    print(f"JSON report written to {filepath}")


def write_markdown_report(results, filepath):
    """Write a Markdown report to filepath."""
    total = len(results)
    succeeded = sum(1 for r in results if r["success"])
    failed = total - succeeded
    generated_at = datetime.now(timezone.utc).isoformat()

    lines = []
    lines.append("# Web Platform Health Report")
    lines.append("")
    lines.append(f"Generated: {generated_at}")
    lines.append("Tool version: 0.7")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Total URLs: {total}")
    lines.append(f"- Succeeded: {succeeded}")
    lines.append(f"- Failed: {failed}")
    lines.append("")
    lines.append("## Results")
    lines.append("")
    lines.append("| # | URL | Status | Time (s) | Notes |")
    lines.append("|---|-----|--------|----------|-------|")
    for i, r in enumerate(results, start=1):
        if r["success"]:
            status = str(r["status_code"])
            time_s = f"{r['response_time']:.3f}"
            notes = f"{r['redirects']} redirect(s)"
            if r.get("keyword_check"):
                kc = r["keyword_check"]
                notes += f"; keyword '{kc['expected']}' found"
        else:
            status = "FAIL"
            time_s = "-"
            notes = r["error"] or "unknown error"
        lines.append(f"| {i} | {r['url']} | {status} | {time_s} | {notes} |")

    # Optional: certificate and header details
    detailed = [r for r in results if r.get("certificate") or r.get("headers")]
    if detailed:
        lines.append("")
        lines.append("## Details")
        for r in detailed:
            lines.append("")
            lines.append(f"### {r['url']}")
            cert = r.get("certificate")
            if cert:
                if "error" in cert:
                    lines.append(f"- Certificate: ERROR - {cert['error']}")
                else:
                    lines.append(f"- Certificate subject: {cert['subject_cn']}")
                    lines.append(f"- Certificate issuer: {cert['issuer_cn']}")
                    lines.append(f"- Certificate expires: {cert['not_after']}")
                    lines.append(f"- Days until expiry: {cert['days_left']}")
            headers = r.get("headers")
            if headers:
                lines.append("- Security headers:")
                for name, info in headers.items():
                    lines.append(f"  - {name}: {info['status']}")

    with open(filepath, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Markdown report written to {filepath}")


def main():
    """Entry point of the script."""
    args = parse_arguments()

    if args.url:
        result = check_single_url(args.url, args.timeout,
                                  check_cert=args.check_cert,
                                  check_headers=args.check_headers,
                                  expect=args.expect)
        print_result(result)
        results = [result]
    else:
        results = check_from_file(args.file, args.timeout,
                                  check_cert=args.check_cert,
                                  check_headers=args.check_headers,
                                  expect=args.expect)
        if results is None:
            sys.exit(1)

    if args.report_json:
        write_json_report(results, args.report_json)
    if args.report_md:
        write_markdown_report(results, args.report_md)

    success = all(r["success"] for r in results)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
