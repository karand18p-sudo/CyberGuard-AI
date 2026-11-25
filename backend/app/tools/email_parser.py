
import re
from email import policy
from email.parser import Parser
from email.utils import getaddresses
from urllib.parse import parse_qs, urlsplit

from bs4 import BeautifulSoup


MAX_EMAIL_LINKS = 10

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+",
    re.IGNORECASE,
)

URGENCY_KEYWORDS = (
    "urgent",
    "immediately",
    "act now",
    "verify now",
    "account suspended",
    "account will be closed",
    "limited time",
    "final warning",
    "payment required",
    "within 24 hours",
    "unauthorized access",
    "click immediately",
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

BRAND_DOMAINS = {
    "amazon": {"amazon.com"},
    "apple": {"apple.com"},
    "google": {"google.com"},
    "microsoft": {"microsoft.com"},
    "paypal": {"paypal.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
}


def _extract_addresses(value: str) -> list[str]:
    """Extract normalized email addresses from a header."""
    if not value:
        return []

    addresses = getaddresses([value])

    return sorted({
        address.strip().lower()
        for _, address in addresses
        if address and "@" in address
    })


def _get_domain(address: str) -> str:
    """Return the domain portion of an email address."""
    if "@" not in address:
        return ""

    return address.rsplit("@", 1)[1].lower().strip(".")


def _extract_body(message) -> tuple[str, str]:
    """Extract plain-text and HTML body content."""
    plain_parts = []
    html_parts = []

    for part in message.walk():
        if part.is_multipart():
            continue

        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            continue

        if not isinstance(content, str):
            continue

        if content_type == "text/plain":
            plain_parts.append(content)

        elif content_type == "text/html":
            html_parts.append(content)

    return "\n".join(plain_parts), "\n".join(html_parts)


def _extract_links(plain_text: str, html_text: str) -> list[str]:
    """Extract unique HTTP(S) links, with a maximum of 10."""
    links = []

    def add_link(value: str):
        value = value.strip().rstrip(".,;:!?)\"]}")

        if not value:
            return

        try:
            parsed = urlsplit(value)

            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
            ):
                return

            normalized = value

            if normalized not in links:
                links.append(normalized)

        except ValueError:
            return

    for match in URL_PATTERN.findall(plain_text):
        add_link(match)

    if html_text:
        soup = BeautifulSoup(html_text, "html.parser")

        for anchor in soup.find_all("a", href=True):
            add_link(anchor["href"])

        for match in URL_PATTERN.findall(soup.get_text(" ")):
            add_link(match)

    return links[:MAX_EMAIL_LINKS]


def _check_authentication(authentication_results: str) -> bool:
    """Return True when SPF, DKIM or DMARC explicitly fails."""
    if not authentication_results:
        return False

    return bool(
        re.search(
            r"\b(?:spf|dkim|dmarc)\s*=\s*fail\b",
            authentication_results,
            re.IGNORECASE,
        )
    )


def _check_reply_to_mismatch(
    from_addresses: list[str],
    reply_to_addresses: list[str],
) -> bool:
    """Detect a Reply-To address using a different sender domain."""
    if not from_addresses or not reply_to_addresses:
        return False

    from_domains = {
        _get_domain(address)
        for address in from_addresses
    }

    reply_domains = {
        _get_domain(address)
        for address in reply_to_addresses
    }

    return bool(
        from_domains
        and reply_domains
        and not reply_domains.issubset(from_domains)
    )


def _check_display_name_impersonation(
    from_header: str,
    from_addresses: list[str],
) -> bool:
    """Detect known brand names sent from unrelated domains."""
    if not from_header or not from_addresses:
        return False

    display_names = [
        name.lower()
        for name, address in getaddresses([from_header])
        if name and address
    ]

    sender_domains = {
        _get_domain(address)
        for address in from_addresses
    }

    for display_name in display_names:
        for brand, trusted_domains in BRAND_DOMAINS.items():
            if brand in display_name:
                if not any(
                    domain == trusted
                    or domain.endswith("." + trusted)
                    for domain in sender_domains
                    for trusted in trusted_domains
                ):
                    return True

    return False


def _check_urgency(body: str, subject: str) -> bool:
    """Detect common urgency and pressure language."""
    content = f"{subject} {body}".lower()

    return any(
        keyword in content
        for keyword in URGENCY_KEYWORDS
    )


def _check_shortener_or_redirect(links: list[str]) -> bool:
    """Detect known URL shorteners and common redirect parameters."""
    redirect_parameters = {
        "url",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "return",
        "returnurl",
        "next",
        "target",
        "continue",
    }

    for link in links:
        try:
            parsed = urlsplit(link)
            hostname = (parsed.hostname or "").lower()

            if hostname in SHORTENER_DOMAINS:
                return True

            query_parameters = {
                key.lower()
                for key in parse_qs(parsed.query)
            }

            if query_parameters.intersection(redirect_parameters):
                return True

        except ValueError:
            continue

    return False


def parse_email(raw_email: str) -> dict:
    """
    Parse an email and identify common phishing indicators.

    This function performs local, rule-based analysis only.
    It does not contact external services or create database records.
    """
    if not isinstance(raw_email, str) or not raw_email.strip():
        raise ValueError("A non-empty raw email is required.")

    try:
        message = Parser(policy=policy.default).parsestr(raw_email)
    except (TypeError, ValueError) as error:
        raise ValueError("Could not parse the supplied email.") from error

    from_header = str(message.get("From", ""))
    reply_to_header = str(message.get("Reply-To", ""))
    return_path = str(message.get("Return-Path", ""))
    authentication_results = str(
        message.get("Authentication-Results", "")
    )

    from_addresses = _extract_addresses(from_header)
    reply_to_addresses = _extract_addresses(reply_to_header)
    return_path_addresses = _extract_addresses(return_path)

    received_headers = [
        str(value)
        for value in message.get_all("Received", [])
    ]

    plain_text, html_text = _extract_body(message)

    body_text = plain_text

    if html_text:
        html_body = BeautifulSoup(
            html_text,
            "html.parser",
        ).get_text(" ", strip=True)

        body_text = f"{body_text}\n{html_body}".strip()

    subject = str(message.get("Subject", ""))

    links = _extract_links(plain_text, html_text)

    detections = []

    checks = [
        (
            "AUTH_FAIL",
            _check_authentication(authentication_results),
            "Email authentication reports an SPF, DKIM or DMARC failure.",
        ),
        (
            "REPLYTO_MISMATCH",
            _check_reply_to_mismatch(
                from_addresses,
                reply_to_addresses,
            ),
            "Reply-To uses a different domain from the sender address.",
        ),
        (
            "DISPLAY_NAME_IMPERSONATION",
            _check_display_name_impersonation(
                from_header,
                from_addresses,
            ),
            "The sender display name appears to impersonate a known brand.",
        ),
        (
            "URGENCY_LANGUAGE",
            _check_urgency(body_text, subject),
            "The email contains urgency or pressure language.",
        ),
        (
            "SHORTENER_OR_REDIRECT",
            _check_shortener_or_redirect(links),
            "The email contains a URL shortener or redirect-style link.",
        ),
    ]

    for code, detected, observation in checks:
        if detected:
            detections.append({
                "code": code,
                "status": "confirmed",
                "observation": observation,
            })

    return {
        "subject": subject,
        "from": from_header,
        "from_addresses": from_addresses,
        "reply_to": reply_to_header,
        "reply_to_addresses": reply_to_addresses,
        "return_path": return_path,
        "return_path_addresses": return_path_addresses,
        "authentication_results": authentication_results,
        "received": received_headers,
        "body_text": body_text,
        "links": links,
        "detection_count": len(detections),
        "detections": detections,
    }
