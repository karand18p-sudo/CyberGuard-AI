
import base64
from unittest.mock import patch

import httpx
import pytest
import backend.app.tools.virustotal as vt

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.config import settings
from backend.app.models.virustotal_cache import VirusTotalCache
from backend.app.tools.virustotal import (
    _url_id,
    check_url_reputation,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    VirusTotalCache.__table__.create(bind=engine)

    TestingSession = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    session = TestingSession()

    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def api_key(monkeypatch):
    monkeypatch.setattr(
        settings,
        "VIRUSTOTAL_API_KEY",
        "test-api-key",
    )


@pytest.fixture
def no_rate_limit_wait(monkeypatch):
    """Prevent real waiting during mocked API tests."""
    monkeypatch.setattr(
        vt,
        "_wait_for_rate_limit",
        lambda: None,
    )


def make_report(malicious_count):
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious_count,
                    "suspicious": 0,
                    "harmless": 10,
                    "undetected": 5,
                }
            }
        }
    }


def test_url_id_encoding():
    url = "https://example.com/login"

    expected = (
        base64.urlsafe_b64encode(url.encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )

    assert _url_id(url) == expected


def test_three_or_more_detections_are_malicious(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return httpx.Response(
            200,
            json=make_report(3),
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_reputation(
        "https://example.com/login",
        db,
    )

    assert result["evidence_code"] == "VT_MALICIOUS_3PLUS"
    assert result["malicious"] is True
    assert result["malicious_count"] == 3
    assert result["status"] == "success"
    assert result["from_cache"] is False


def test_fewer_than_three_detections_are_not_flagged(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return httpx.Response(
            200,
            json=make_report(2),
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_reputation(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "VT_MALICIOUS_UNDER_3"
    assert result["malicious"] is False
    assert result["malicious_count"] == 2


def test_successful_response_is_cached(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    calls = {"count": 0}

    def mock_get(*args, **kwargs):
        calls["count"] += 1

        return httpx.Response(
            200,
            json=make_report(5),
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    url = "https://example.com/account"

    first_result = check_url_reputation(url, db)
    second_result = check_url_reputation(url, db)

    assert calls["count"] == 1
    assert first_result["from_cache"] is False
    assert second_result["from_cache"] is True
    assert second_result["malicious_count"] == 5

    assert db.query(VirusTotalCache).count() == 1


def test_missing_api_key_returns_unavailable(
    db, monkeypatch
):
    monkeypatch.setattr(
        settings,
        "VIRUSTOTAL_API_KEY",
        None,
    )

    result = check_url_reputation(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"
    assert result["malicious"] is None


def test_timeout_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        raise httpx.TimeoutException("Test timeout")

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_reputation(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_not_found_report_is_not_classified_as_safe(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return httpx.Response(
            404,
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_reputation(
        "https://example.com/unknown",
        db,
    )

    assert result["evidence_code"] == "VT_REPORT_NOT_FOUND"
    assert result["status"] == "not_found"
    assert result["malicious"] is None


def test_rate_limit_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return httpx.Response(
            429,
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_reputation(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_rate_limiter_waits_when_slot_is_not_available():
    with patch.object(
        vt.time,
        "monotonic",
        side_effect=[100.0, 100.0],
    ):
        with patch.object(vt.time, "sleep") as mock_sleep:
            with vt._rate_limit_lock:
                vt._next_request_at = 110.0

            vt._wait_for_rate_limit()

            mock_sleep.assert_called_once_with(10.0)


def test_rate_limiter_does_not_wait_when_slot_is_available():
    with patch.object(
        vt.time,
        "monotonic",
        return_value=200.0,
    ):
        with patch.object(vt.time, "sleep") as mock_sleep:
            with vt._rate_limit_lock:
                vt._next_request_at = 0.0

            vt._wait_for_rate_limit()

            mock_sleep.assert_not_called()
