
import pytest

from backend.app.tools.lookalike import analyze_lookalike


@pytest.mark.parametrize(
    "domain, expected_brand",
    [
        ("g00gle.com", "google.com"),
        ("paypai.com", "paypal.com"),
        ("amaz0n.com", "amazon.com"),
        ("faceb00k.com", "facebook.com"),
        ("micros0ft.com", "microsoft.com"),
    ],
)
def test_lookalike_domains_are_detected(domain, expected_brand):
    result = analyze_lookalike(domain)

    assert result["evidence_code"] == "LOOKALIKE_DOMAIN_DETECTED"
    assert result["matched_brand"] == expected_brand


@pytest.mark.parametrize(
    "domain",
    [
        "google.com",
        "paypal.com",
        "amazon.com",
        "microsoft.com",
    ],
)
def test_official_domains_are_not_detected(domain):
    result = analyze_lookalike(domain)

    assert result["evidence_code"] == "LOOKALIKE_NOT_DETECTED"


def test_punycode_domain_is_detected():
    result = analyze_lookalike("xn--pple-43d.com")

    assert result["evidence_code"] == "PUNYCODE_DOMAIN_DETECTED"
