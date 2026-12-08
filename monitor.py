#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 2: Added error handling for network and URL errors
"""

import argparse
import sys
import requests


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Web Platform Health & Link Monitor"
    )
    parser.add_argument(
        "--url",
        required=True,
        help="Target URL to check (e.g., https://example.com)"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)"
    )
    return parser.parse_args()


def check_url(url, timeout):
    """Send an HTTP GET request and print basic results.
    Returns True on success, False on failure.
    """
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

    # Success path: no exception was raised
    elapsed_seconds = response.elapsed.total_seconds()
    print(f"URL:            {url}")
    print(f"Status Code:    {response.status_code}")
    print(f"Response Time:  {elapsed_seconds:.3f} seconds")
    print(f"Final URL:      {response.url}")
    print(f"Redirects:      {len(response.history)}")
    return True


def main():
    """Entry point of the script."""
    args = parse_arguments()
    success = check_url(args.url, args.timeout)
    # Exit code 0 = success, 1 = failure (useful for CI/CD)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
