
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest
import backend.app.tools.safebrowsing as sb

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.config import settings
from backend.app.models.safebrowsing_cache import SafeBrowsingCache
from backend.app.tools.safebrowsing import (
    _url_hash,
    check_url_safebrowsing,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    SafeBrowsingCache.__table__.create(bind=engine)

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
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "test-api-key",
    )


@pytest.fixture
def no_rate_limit_wait(monkeypatch):
    """Prevent real waiting during mocked API tests."""
    monkeypatch.setattr(
        sb,
        "_wait_for_rate_limit",
        lambda: None,
    )


def make_threat_response():
    return {
        "cacheDuration": "300s",
        "threats": [
            {
                "url": "https://malware.example.com/",
                "threatTypes": ["MALWARE"],
            }
        ],
    }


def make_safe_response():
    return {
        "cacheDuration": "300s",
        "threats": [],
    }


def make_http_response(data, status_code=200, url="https://example.com/"):
    return httpx.Response(
        status_code,
        json=data,
        request=httpx.Request("GET", url),
    )


def test_url_hash_is_sha256():
    url = "https://example.com/login"

    assert _url_hash(url) == (
        __import__("hashlib").sha256(
            url.encode("utf-8")
        ).hexdigest()
    )


def test_threat_match_is_detected(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        assert args[0] == sb.SAFE_BROWSING_URL
        assert kwargs["params"] == {
            "key": "test-api-key",
            "urls": "https://malware.example.com/",
        }
        assert kwargs["timeout"] == sb.REQUEST_TIMEOUT

        return make_http_response(
            make_threat_response(),
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://malware.example.com/",
        db,
    )

    assert result["evidence_code"] == "SB_MATCH"
    assert result["source"] == "Google Safe Browsing"
    assert result["status"] == "success"
    assert result["threat_detected"] is True
    assert result["threat_types"] == ["MALWARE"]
    assert result["from_cache"] is False


def test_no_threat_match_is_reported(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return make_http_response(
            make_safe_response(),
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SB_NO_MATCH"
    assert result["status"] == "success"
    assert result["threat_detected"] is False
    assert result["threat_types"] == []


def test_successful_threat_response_is_cached(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    calls = {"count": 0}

    def mock_get(*args, **kwargs):
        calls["count"] += 1

        return make_http_response(
            make_threat_response(),
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    url = "https://malware.example.com/"

    first_result = check_url_safebrowsing(url, db)
    second_result = check_url_safebrowsing(url, db)

    assert calls["count"] == 1
    assert first_result["from_cache"] is False
    assert second_result["from_cache"] is True
    assert second_result["evidence_code"] == "SB_MATCH"

    assert db.query(SafeBrowsingCache).count() == 1


def test_no_match_response_is_cached(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    calls = {"count": 0}

    def mock_get(*args, **kwargs):
        calls["count"] += 1

        return make_http_response(
            make_safe_response(),
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    url = "https://example.com/"

    first_result = check_url_safebrowsing(url, db)
    second_result = check_url_safebrowsing(url, db)

    assert calls["count"] == 1
    assert first_result["evidence_code"] == "SB_NO_MATCH"
    assert second_result["evidence_code"] == "SB_NO_MATCH"
    assert second_result["from_cache"] is True


def test_expired_cache_triggers_new_request(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    url = "https://example.com/expired"

    expired_entry = SafeBrowsingCache(
        url_hash=_url_hash(url),
        response_json='{"cacheDuration": "60s", "threats": []}',
        cached_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    db.add(expired_entry)
    db.commit()

    calls = {"count": 0}

    def mock_get(*args, **kwargs):
        calls["count"] += 1

        return make_http_response(
            make_safe_response(),
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(url, db)

    assert calls["count"] == 1
    assert result["evidence_code"] == "SB_NO_MATCH"
    assert result["from_cache"] is False
    assert db.query(SafeBrowsingCache).count() == 1


def test_missing_api_key_returns_unavailable(
    db, monkeypatch
):
    monkeypatch.setattr(
        settings,
        "GOOGLE_SAFE_BROWSING_API_KEY",
        None,
    )

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"
    assert result["threat_detected"] is None


def test_timeout_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        raise httpx.TimeoutException("Test timeout")

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_http_error_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return make_http_response(
            {"error": "Rate limit exceeded"},
            status_code=429,
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_invalid_json_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return httpx.Response(
            200,
            text="not valid json",
            request=httpx.Request("GET", args[0]),
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_invalid_response_structure_returns_unavailable(
    db, api_key, monkeypatch, no_rate_limit_wait
):
    def mock_get(*args, **kwargs):
        return make_http_response(
            {
                "cacheDuration": "300s",
                "threats": "invalid",
            },
            url=args[0],
        )

    monkeypatch.setattr(httpx, "get", mock_get)

    result = check_url_safebrowsing(
        "https://example.com/",
        db,
    )

    assert result["evidence_code"] == "SOURCE_UNAVAILABLE"
    assert result["status"] == "unavailable"


def test_rate_limiter_waits_when_slot_is_not_available():
    with patch.object(
        sb.time,
        "monotonic",
        side_effect=[100.0, 100.0],
    ):
        with patch.object(sb.time, "sleep") as mock_sleep:
            with sb._rate_limit_lock:
                sb._next_request_at = 105.0

            sb._wait_for_rate_limit()

            mock_sleep.assert_called_once_with(5.0)


def test_rate_limiter_does_not_wait_when_slot_is_available():
    with patch.object(
        sb.time,
        "monotonic",
        return_value=200.0,
    ):
        with patch.object(sb.time, "sleep") as mock_sleep:
            with sb._rate_limit_lock:
                sb._next_request_at = 0.0

            sb._wait_for_rate_limit()

            mock_sleep.assert_not_called()
