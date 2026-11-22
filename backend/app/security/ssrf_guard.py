
import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit


def validate_url(url: str) -> str:
    """
    Validate and normalize a URL to protect against SSRF.
    Returns the normalized URL if safe.
    Raises ValueError if unsafe.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty")

    url = url.strip()

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are allowed")

        if not parsed.hostname:
            raise ValueError("Invalid URL: hostname missing")

        if parsed.username or parsed.password:
            raise ValueError("Credentials in URLs are not allowed")

        hostname = parsed.hostname.rstrip(".").lower()

        if not hostname:
            raise ValueError("Invalid hostname")

        # Resolve hostname and check every returned IP.
        try:
            addresses = socket.getaddrinfo(
                hostname,
                parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
                type=socket.SOCK_STREAM
            )
        except socket.gaierror:
            raise ValueError("Unable to resolve hostname")

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                raise ValueError("Private or non-public IP addresses are blocked")

        normalized = urlunsplit((
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.query,
            ""
        ))

        return normalized

    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc
if __name__ == "__main__":
    tests = [
        "http://127.0.0.1",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "file:///etc/passwd",
    ]

    for url in tests:
        try:
            validate_url(url)
            print("NOT BLOCKED:", url)
        except ValueError as error:
            print("BLOCKED:", url, "|", error)