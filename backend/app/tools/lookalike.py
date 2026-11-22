
from urllib.parse import urlsplit

import tldextract


BRAND_DOMAINS = [
    "google.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "netflix.com",
    "youtube.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "github.com",
    "dropbox.com",
    "adobe.com",
    "spotify.com",
    "yahoo.com",
    "outlook.com",
    "gmail.com",
    "telegram.org",
    "binance.com",
    "coinbase.com",
    "wikipedia.org",
    "reddit.com",
]


def levenshtein_distance(first: str, second: str) -> int:
    """Calculate the edit distance between two strings."""
    previous = list(range(len(second) + 1))

    for i, char1 in enumerate(first, start=1):
        current = [i]

        for j, char2 in enumerate(second, start=1):
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            replace_cost = previous[j - 1] + (char1 != char2)

            current.append(
                min(insert_cost, delete_cost, replace_cost)
            )

        previous = current

    return previous[-1]


def analyze_lookalike(domain: str) -> dict:
    """
    Detect domains that imitate popular brands
    and identify punycode domains.
    """
    try:
        value = domain.strip()

        if not value:
            raise ValueError("Domain cannot be empty")

        parsed = urlsplit(
            value if "://" in value else f"//{value}"
        )

        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Invalid domain")

        hostname = hostname.rstrip(".").lower()

        # Detect internationalized/punycode hostnames.
        if any(label.startswith("xn--") for label in hostname.split(".")):
            return {
                "evidence_code": "PUNYCODE_DOMAIN_DETECTED",
                "domain": hostname,
                "matched_brand": None,
                "edit_distance": None,
            }

        extracted = tldextract.extract(hostname)
        registered_domain = (
            extracted.domain.lower()
            + "."
            + extracted.suffix.lower()
            if extracted.suffix
            else hostname
        )

        # Exact official domains are not lookalikes.
        if registered_domain in BRAND_DOMAINS:
            return {
                "evidence_code": "LOOKALIKE_NOT_DETECTED",
                "domain": registered_domain,
                "matched_brand": None,
                "edit_distance": 0,
            }

        suspicious_matches = []

        for brand in BRAND_DOMAINS:
            brand_name = brand.split(".")[0]
            distance = levenshtein_distance(
                extracted.domain.lower(),
                brand_name
            )

            if distance <= 2:
                suspicious_matches.append((brand, distance))

        if suspicious_matches:
            matched_brand, distance = min(
                suspicious_matches,
                key=lambda item: item[1]
            )

            return {
                "evidence_code": "LOOKALIKE_DOMAIN_DETECTED",
                "domain": registered_domain,
                "matched_brand": matched_brand,
                "edit_distance": distance,
            }

        return {
            "evidence_code": "LOOKALIKE_NOT_DETECTED",
            "domain": registered_domain,
            "matched_brand": None,
            "edit_distance": None,
        }

    except (ValueError, AttributeError):
        return {
            "evidence_code": "LOOKALIKE_CHECK_UNAVAILABLE",
            "domain": domain,
            "matched_brand": None,
            "edit_distance": None,
        }
