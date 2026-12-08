"""
Tests for monitor.py pure functions.
Run with: pytest
"""

import os
import tempfile
import monitor


# ---------- get_hostname ----------

def test_get_hostname_https():
    """Extract hostname from a standard HTTPS URL."""
    assert monitor.get_hostname("https://example.com/path") == "example.com"


def test_get_hostname_with_port():
    """Strip port from hostname."""
    assert monitor.get_hostname("https://example.com:8080/path") == "example.com"


def test_get_hostname_no_scheme():
    """Return None when scheme is missing."""
    assert monitor.get_hostname("example.com/path") is None


def test_get_hostname_empty():
    """Return None for empty-ish input."""
    assert monitor.get_hostname("https://") is None


# ---------- evaluate_header ----------

def test_evaluate_header_missing():
    """Missing header should be flagged."""
    status, _ = monitor.evaluate_header("X-Frame-Options", None)
    assert status == "MISSING"


def test_evaluate_header_xfo_good():
    """DENY is a valid X-Frame-Options value."""
    status, _ = monitor.evaluate_header("X-Frame-Options", "DENY")
    assert status == "PRESENT"


def test_evaluate_header_xfo_bad():
    """Unknown X-Frame-Options value should be WEAK."""
    status, _ = monitor.evaluate_header("X-Frame-Options", "ALLOWALL")
    assert status == "WEAK"


def test_evaluate_header_nosniff_good():
    """nosniff is the only valid X-Content-Type-Options value."""
    status, _ = monitor.evaluate_header("X-Content-Type-Options", "nosniff")
    assert status == "PRESENT"


def test_evaluate_header_csp_weak():
    """CSP with unsafe-inline should be WEAK."""
    status, _ = monitor.evaluate_header(
        "Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'"
    )
    assert status == "WEAK"


# ---------- check_keyword ----------

def test_check_keyword_found():
    """Keyword present in body should return True."""
    assert monitor.check_keyword("Welcome to our website", "Welcome") is True


def test_check_keyword_case_insensitive():
    """Matching should ignore case."""
    assert monitor.check_keyword("Welcome to our website", "welcome") is True


def test_check_keyword_not_found():
    """Missing keyword should return False."""
    assert monitor.check_keyword("Welcome to our website", "goodbye") is False


# ---------- load_urls_from_file ----------

def test_load_urls_from_file_basic():
    """Read URLs, skipping comments and empty lines."""
    content = (
        "# Production\n"
        "https://a.com\n"
        "\n"
        "https://b.com\n"
        "# Test\n"
        "https://c.com\n"
    )
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as f:
        f.write(content)
        path = f.name
    try:
        urls = monitor.load_urls_from_file(path)
        assert urls == ["https://a.com", "https://b.com", "https://c.com"]
    finally:
        os.unlink(path)


def test_load_urls_from_file_missing():
    """Missing file should return None."""
    assert monitor.load_urls_from_file("does-not-exist.txt") is None
