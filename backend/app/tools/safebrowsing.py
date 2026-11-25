
import hashlib
import json
import math
import re
import threading
import time

from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.safebrowsing_cache import SafeBrowsingCache


# Google Safe Browsing API v5
SAFE_BROWSING_URL = (
    "https://safebrowsing.googleapis.com/v5/urls:search"
)

REQUEST_TIMEOUT = 8.0

# Conservative local request spacing.
MIN_REQUEST_INTERVAL = 1.0

_rate_limit_lock = threading.Lock()
_next_request_at = 0.0


def _wait_for_rate_limit():
    """Maintain request spacing within this process."""
    global _next_request_at

    now = time.monotonic()

    with _rate_limit_lock:
        scheduled_time = max(now, _next_request_at)
        _next_request_at = scheduled_time + MIN_REQUEST_INTERVAL

    wait_time = scheduled_time - now

    if wait_time > 0:
        time.sleep(wait_time)


def _url_hash(url: str) -> str:
    """Generate a SHA-256 cache key for a URL."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _parse_cache_duration(value: str):
    """Parse Google's protobuf duration string, such as 300s."""
    if not isinstance(value, str):
        return None

    if not re.fullmatch(r"\d+(?:\.\d{1,9})?s", value):
        return None

    try:
        seconds = float(value[:-1])

        if not math.isfinite(seconds) or seconds < 0:
            return None

        return timedelta(seconds=seconds)

    except (ValueError, OverflowError):
        return None


def _unavailable(reason: str) -> dict:
    """Return a consistent unavailable result."""
    return {
        "evidence_code": "SOURCE_UNAVAILABLE",
        "source": "Google Safe Browsing",
        "status": "unavailable",
        "threat_detected": None,
        "threat_types": [],
        "observation": reason,
        "from_cache": False,
    }


def _cached_response(db: Session, url_hash: str):
    """Return a valid, unexpired cached API response."""
    cached = (
        db.query(SafeBrowsingCache)
        .filter(SafeBrowsingCache.url_hash == url_hash)
        .first()
    )

    if cached is None:
        return None

    cached_at = cached.cached_at

    # SQLite may return timezone-naive datetime values.
    if cached_at.tzinfo is None:
        cached_at = cached_at.replace(tzinfo=timezone.utc)

    try:
        data = json.loads(cached.response_json)

        if not isinstance(data, dict):
            raise ValueError("Invalid cached response")

        cache_duration = _parse_cache_duration(
            data.get("cacheDuration")
        )

        if cache_duration is None:
            raise ValueError("Invalid cache duration")

        cache_expires_at = cached_at + cache_duration

        if datetime.now(timezone.utc) >= cache_expires_at:
            db.delete(cached)
            db.commit()
            return None

        return data

    except (TypeError, ValueError, OverflowError):
        db.delete(cached)
        db.commit()
        return None


def _build_result(data: dict, from_cache: bool = False) -> dict:
    """Convert a Safe Browsing API response into structured evidence."""
    try:
        if not isinstance(data, dict):
            raise ValueError("Invalid response")

        threats = data.get("threats", [])

        if not isinstance(threats, list):
            raise ValueError("Invalid threats field")

        cache_duration = _parse_cache_duration(
            data.get("cacheDuration")
        )

        if cache_duration is None:
            raise ValueError("Invalid cache duration")

        threat_types = set()

        for threat in threats:
            if not isinstance(threat, dict):
                raise ValueError("Invalid threat entry")

            types = threat.get("threatTypes")

            if not isinstance(types, list):
                raise ValueError("Invalid threat types")

            for threat_type in types:
                if (
                    not isinstance(threat_type, str)
                    or not threat_type.strip()
                ):
                    raise ValueError("Invalid threat type")

                threat_types.add(threat_type)

        sorted_types = sorted(threat_types)
        is_threat = bool(sorted_types)

        return {
            "evidence_code": (
                "SB_MATCH"
                if is_threat
                else "SB_NO_MATCH"
            ),
            "source": "Google Safe Browsing",
            "status": "success",
            "threat_detected": is_threat,
            "threat_types": sorted_types,
            "observation": (
                "Google Safe Browsing identified: "
                + ", ".join(sorted_types)
                if is_threat
                else "Google Safe Browsing found no known threat match."
            ),
            "from_cache": from_cache,
        }

    except (TypeError, ValueError):
        return _unavailable(
            "Google Safe Browsing returned an incomplete or invalid report."
        )


def check_url_safebrowsing(url: str, db: Session) -> dict:
    """
    Check a URL against Google Safe Browsing API v5.

    Features:
    - Google Safe Browsing API v5 URL search.
    - Eight-second HTTP timeout.
    - Thread-safe in-process request spacing.
    - Database caching using Google's cacheDuration.
    - Caches both threat matches and no-match responses.
    - Structured threat evidence.
    - Safe handling of API and network failures.

    Does not create Evidence records. The URL analyst is responsible
    for recording evidence through the evidence service.
    """
    if not isinstance(url, str) or not url.strip():
        return _unavailable("A valid URL is required.")

    api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY

    if not api_key:
        return _unavailable(
            "Google Safe Browsing API key is not configured."
        )

    url = url.strip()
    url_hash = _url_hash(url)

    try:
        cached_response = _cached_response(db, url_hash)

        if cached_response is not None:
            return _build_result(
                cached_response,
                from_cache=True,
            )

        params = {
            "key": api_key,
            "urls": url,
        }

        _wait_for_rate_limit()

        response = httpx.get(
            SAFE_BROWSING_URL,
            params=params,
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
        )

        response.raise_for_status()

        data = response.json()

        result = _build_result(data)

        # Never cache invalid or incomplete responses.
        if result["status"] != "success":
            return result

        cache_entry = SafeBrowsingCache(
            url_hash=url_hash,
            response_json=json.dumps(data),
        )

        db.add(cache_entry)
        db.commit()

        result["from_cache"] = False

        return result

    except httpx.TimeoutException:
        db.rollback()
        return _unavailable(
            "Google Safe Browsing request timed out."
        )

    except httpx.HTTPStatusError as error:
        db.rollback()
        return _unavailable(
            f"Google Safe Browsing returned HTTP status "
            f"{error.response.status_code}."
        )

    except httpx.HTTPError:
        db.rollback()
        return _unavailable(
            "Could not connect to Google Safe Browsing."
        )

    except (ValueError, TypeError):
        db.rollback()
        return _unavailable(
            "Google Safe Browsing returned an invalid response."
        )

    except Exception:
        db.rollback()
        return _unavailable(
            "Google Safe Browsing check failed unexpectedly."
        )
