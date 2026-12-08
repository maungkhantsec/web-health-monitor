#!/usr/bin/env python3
"""
Web Platform Health & Link Monitor
Version 1: Basic HTTP check (status code, response time, redirects)
"""

import argparse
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
    """Send an HTTP GET request and print basic results."""
    # allow_redirects=True is the default; we keep it explicit for clarity
    response = requests.get(url, timeout=timeout, allow_redirects=True)

    # response.elapsed is a timedelta; .total_seconds() converts it to float
    elapsed_seconds = response.elapsed.total_seconds()

    print(f"URL:            {url}")
    print(f"Status Code:    {response.status_code}")
    print(f"Response Time:  {elapsed_seconds:.3f} seconds")
    print(f"Final URL:      {response.url}")
    print(f"Redirects:      {len(response.history)}")


def main():
    """Entry point of the script."""
    args = parse_arguments()
    check_url(args.url, args.timeout)


if __name__ == "__main__":
    main()
