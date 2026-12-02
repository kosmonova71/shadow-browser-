import socket
from pathlib import Path

import pytest

from url_policy import (
    is_safe_download_url,
    is_safe_http_url,
    normalize_navigation_url,
    safe_filename,
    unique_filepath,
)


@pytest.mark.parametrize("url", ["https://example.com/page?q=test", "http://example.com"])
def test_http_policy_accepts_public_urls(url):
    assert is_safe_http_url(url)
    assert is_safe_download_url(url)


def test_http_policy_rejects_credentials():
    url = "https://user:pass@example.com"
    assert not is_safe_http_url(url)
    assert not is_safe_download_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://localhost",
        "http://169.254.169.254/latest/meta-data",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "http://[::1]",
    ],
)
def test_internal_network_targets_are_blocked_for_downloads(url):
    assert is_safe_http_url(url)
    assert not is_safe_download_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.1",
        "http://0x7f000001",
        "http://2130706433",
        "http://0177.0.0.1",
        "http://[::ffff:127.0.0.1]",
        "http://0x7f.1",
    ],
)
def test_noncanonical_ip_notation_is_blocked(url):
    assert not is_safe_http_url(url, block_internal=True)
    assert not is_safe_download_url(url)


def test_dot_prefixed_input_is_not_treated_as_url():
    assert normalize_navigation_url(".hidden") is None or normalize_navigation_url(".hidden").startswith("https://duckduckgo.com")


def test_navigation_normalizes_search_and_domain_input():
    assert normalize_navigation_url("example.com/path") == "https://example.com/path"
    assert normalize_navigation_url("hello world") == "https://duckduckgo.com/?q=hello%20world"
    assert normalize_navigation_url(
        "hello", "https://search.example.com/results"
    ) == "https://search.example.com/results?q=hello"


@pytest.mark.parametrize(
    "url,expected",
    [
        ("1.1.1.1", "https://1.1.1.1"),
        ("1.1.1.1:8443/path", "https://1.1.1.1:8443/path"),
        ("8.8.8.8", "https://8.8.8.8"),
        ("[2606:4700:4700::1111]", "https://[2606:4700:4700::1111]"),
    ],
)
def test_navigation_accepts_ip_literals(url, expected):
    assert normalize_navigation_url(url) == expected


@pytest.mark.parametrize("value", ["", " ", "javascript:alert(1)", "file:///etc/passwd", None])
def test_navigation_rejects_unsafe_or_empty_urls(value):
    assert normalize_navigation_url(value) is None


def test_navigation_rejects_credentials_and_overlong_urls():
    assert normalize_navigation_url("https://user:pass@example.com") is None
    assert normalize_navigation_url("https://example.com/" + "x" * 66000) is None


def test_ip_literal_skips_dns_resolution(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("getaddrinfo should not be called for IP literals")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert is_safe_download_url("http://93.184.216.34/file.zip")
    assert not is_safe_download_url("http://192.168.1.1/file.zip")


def test_safe_filename_removes_path_components_and_control_characters():
    assert safe_filename("../../secret?.txt") == "secret"
    assert safe_filename("") == "download"
    assert safe_filename("..") == "download"


def test_unique_filepath_generates_non_overwriting_path(tmp_path):
    first = unique_filepath(tmp_path, "report.pdf")
    (tmp_path / "report.pdf").write_text("x")
    second = unique_filepath(tmp_path, "report.pdf")
    assert Path(first).name == "report.pdf"
    assert Path(second).name == "report_1.pdf"
