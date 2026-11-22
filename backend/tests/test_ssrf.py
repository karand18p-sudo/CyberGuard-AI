import pytest

from backend.app.security.ssrf_guard import validate_url


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://localhost",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "http://169.254.169.254",
        "http://0.0.0.0",
        "file:///etc/passwd",
        "ftp://example.com",
        "http://user:password@example.com",
        "https://[::1]",
    ],
)
def test_unsafe_urls_are_blocked(url):
    with pytest.raises(ValueError):
        validate_url(url)


def test_valid_url_is_normalized():
    result = validate_url("https://EXAMPLE.com/path#section")
    assert result == "https://example.com/path"