#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 3: Added batch mode (--file) with summary reporting
"""

import argparse
import sys
import requests


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Web Platform Health & Link Monitor"
    )
    # Exactly one of --url or --file must be provided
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
    return parser.parse_args()


def check_single_url(url, timeout):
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
    except requests.exceptions.RequestException as e:
        print(f"ERROR: Request failed: {e}")
        return False

    elapsed_seconds = response.elapsed.total_seconds()
    print(f"URL:            {url}")
    print(f"Status Code:    {response.status_code}")
    print(f"Response Time:  {elapsed_seconds:.3f} seconds")
    print(f"Final URL:      {response.url}")
    print(f"Redirects:      {len(response.history)}")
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


def check_from_file(file_path, timeout):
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
        if check_single_url(url, timeout):
            success_count += 1
        else:
            fail_count += 1
        print()  # Blank line between results

    print(f"Summary: {success_count} succeeded, {fail_count} failed")
    return fail_count == 0


def main():
    """Entry point of the script."""
    args = parse_arguments()
    if args.url:
        success = check_single_url(args.url, args.timeout)
    else:
        success = check_from_file(args.file, args.timeout)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
