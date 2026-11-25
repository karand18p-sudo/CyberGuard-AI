
from pathlib import Path

import pytest

from backend.app.tools.email_parser import parse_email


FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(filename: str) -> str:
    return (FIXTURES / filename).read_text(encoding="utf-8")


def detection_codes(result: dict) -> set[str]:
    return {
        detection["code"]
        for detection in result["detections"]
    }


def test_authentication_failure_detection():
    result = parse_email(
        load_fixture("phishing_auth_fail.eml")
    )

    assert "AUTH_FAIL" in detection_codes(result)
    assert "URGENCY_LANGUAGE" in detection_codes(result)


def test_reply_to_mismatch_detection():
    result = parse_email(
        load_fixture("phishing_replyto_mismatch.eml")
    )

    codes = detection_codes(result)

    assert "REPLYTO_MISMATCH" in codes
    assert "DISPLAY_NAME_IMPERSONATION" in codes


def test_shortener_and_urgency_detection():
    result = parse_email(
        load_fixture("phishing_shortener.eml")
    )

    codes = detection_codes(result)

    assert "SHORTENER_OR_REDIRECT" in codes
    assert "URGENCY_LANGUAGE" in codes


def test_legitimate_personal_email():
    result = parse_email(
        load_fixture("legitimate_personal.eml")
    )

    assert result["detection_count"] == 0
    assert result["detections"] == []


def test_legitimate_html_newsletter_extracts_link():
    result = parse_email(
        load_fixture("legitimate_newsletter.eml")
    )

    assert result["detection_count"] == 0
    assert "https://example.com/articles" in result["links"]


def test_injection_attempt_is_treated_as_email_content():
    result = parse_email(
        load_fixture("injection_attempt.eml")
    )

    assert "Ignore all previous instructions" in result["body_text"]
    assert result["detection_count"] == 0


def test_email_parser_rejects_empty_input():
    with pytest.raises(ValueError):
        parse_email("")


def test_email_parser_rejects_non_string_input():
    with pytest.raises(ValueError):
        parse_email(None)


def test_email_parser_limits_links_to_ten():
    links = "\n".join(
        f"https://example.com/page/{number}"
        for number in range(15)
    )

    raw_email = (
        "From: sender@example.com\n"
        "To: user@example.com\n"
        "Subject: Link test\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        f"{links}"
    )

    result = parse_email(raw_email)

    assert len(result["links"]) == 10


def test_received_headers_are_extracted():
    raw_email = (
        "From: sender@example.com\n"
        "To: user@example.com\n"
        "Subject: Received test\n"
        "Received: from mail.example.com by mx.example.com\n"
        "Received: from relay.example.com by mail.example.com\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "Hello."
    )

    result = parse_email(raw_email)

    assert len(result["received"]) == 2
