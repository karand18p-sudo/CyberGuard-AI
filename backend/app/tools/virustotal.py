
import base64
import hashlib
import json
import threading
import time

from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.virustotal_cache import VirusTotalCache


# VirusTotal API configuration
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls/"
REQUEST_TIMEOUT = 8.0

# Cache successful reports for six hours.
CACHE_TTL = timedelta(hours=6)

# Public API rate limit: maximum 4 requests per minute.
MIN_REQUEST_INTERVAL = 15.0

_rate_limit_lock = threading.Lock()
_next_request_at = 0.0


def _wait_for_rate_limit():
    """
    Reserve a request slot to maintain at least 15 seconds
    between outgoing requests within this process.
    """
    global _next_request_at

    now = time.monotonic()

    with _rate_limit_lock:
        scheduled_time = max(now, _next_request_at)
        _next_request_at = scheduled_time + MIN_REQUEST_INTERVAL

    wait_time = scheduled_time - now

    if wait_time > 0:
        time.sleep(wait_time)


def _url_id(url: str) -> str:
    """Convert a URL into the URL-safe identifier used by VirusTotal."""
    encoded = base64.urlsafe_b64encode(url.encode("utf-8"))
    return encoded.decode("ascii").rstrip("=")


def _url_hash(url: str) -> str:
    """Generate a SHA-256 cache key for a URL."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _unavailable(reason: str) -> dict:
    """Return a consistent result when VirusTotal cannot provide data."""
    return {
        "evidence_code": "SOURCE_UNAVAILABLE",
        "source": "VirusTotal",
        "status": "unavailable",
        "malicious": None,
        "malicious_count": None,
        "observation": reason,
        "from_cache": False,
    }


def _cached_response(db: Session, url_hash: str):
    """Return a fresh cached response, or None if unavailable or expired."""
    cached = (
        db.query(VirusTotalCache)
        .filter(VirusTotalCache.url_hash == url_hash)
        .first()
    )

    if cached is None:
        return None

    cached_at = cached.cached_at

    # SQLite can return timezone-naive datetime values.
    if cached_at.tzinfo is None:
        cached_at = cached_at.replace(tzinfo=timezone.utc)

    cache_age = datetime.now(timezone.utc) - cached_at

    if cache_age > CACHE_TTL:
        db.delete(cached)
        db.commit()
        return None

    try:
        return json.loads(cached.response_json)

    except (TypeError, ValueError):
        db.delete(cached)
        db.commit()
        return None


def _build_result(data: dict, from_cache: bool = False) -> dict:
    """Convert a VirusTotal response into structured evidence."""
    try:
        attributes = data["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
        malicious_count = stats["malicious"]

        # bool is a subclass of int in Python, so reject it explicitly.
        if (
            isinstance(malicious_count, bool)
            or not isinstance(malicious_count, int)
            or malicious_count < 0
        ):
            raise ValueError("Invalid malicious detection count")

    except (KeyError, TypeError, ValueError):
        return _unavailable(
            "VirusTotal returned an incomplete or invalid report."
        )

    is_malicious = malicious_count >= 3

    return {
        "evidence_code": (
            "VT_MALICIOUS_3PLUS"
            if is_malicious
            else "VT_MALICIOUS_UNDER_3"
        ),
        "source": "VirusTotal",
        "status": "success",
        "malicious": is_malicious,
        "malicious_count": malicious_count,
        "observation": (
            f"VirusTotal detected {malicious_count} malicious result(s)."
        ),
        "from_cache": from_cache,
    }


def check_url_reputation(url: str, db: Session) -> dict:
    """
    Check a URL against VirusTotal.

    Features:
    - VirusTotal API v3 URL report lookup.
    - Eight-second HTTP timeout.
    - Thread-safe in-process request scheduling.
    - Six-hour database cache.
    - Three-or-more malicious detection threshold.
    - Safe handling of API, network and database failures.

    Does not create Evidence records. The URL analyst is responsible
    for recording evidence through the evidence service.
    """
    if not isinstance(url, str) or not url.strip():
        return _unavailable("A valid URL is required.")

    api_key = settings.VIRUSTOTAL_API_KEY

    if not api_key:
        return _unavailable("VirusTotal API key is not configured.")

    url = url.strip()
    url_hash = _url_hash(url)

    try:
        # Check the database before using API quota.
        cached_response = _cached_response(db, url_hash)

        if cached_response is not None:
            return _build_result(
                cached_response,
                from_cache=True,
            )

        headers = {
            "x-apikey": api_key,
            "Accept": "application/json",
        }

        endpoint = f"{VIRUSTOTAL_URL}{_url_id(url)}"

        # Enforce the local request rate limit before making the request.
        _wait_for_rate_limit()

        response = httpx.get(
            endpoint,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
        )

        # A missing report is not proof that a URL is safe.
        if response.status_code == 404:
            return {
                "evidence_code": "VT_REPORT_NOT_FOUND",
                "source": "VirusTotal",
                "status": "not_found",
                "malicious": None,
                "malicious_count": None,
                "observation": (
                    "VirusTotal has no report for this URL."
                ),
                "from_cache": False,
            }

        response.raise_for_status()

        data = response.json()

        result = _build_result(data)

        # Never cache an incomplete or invalid response.
        if result["status"] != "success":
            return result

        cache_entry = VirusTotalCache(
            url_hash=url_hash,
            response_json=json.dumps(data),
        )

        db.add(cache_entry)
        db.commit()

        result["from_cache"] = False

        return result

    except httpx.TimeoutException:
        db.rollback()
        return _unavailable("VirusTotal request timed out.")

    except httpx.HTTPStatusError as error:
        db.rollback()

        return _unavailable(
            f"VirusTotal returned HTTP status "
            f"{error.response.status_code}."
        )

    except httpx.HTTPError:
        db.rollback()
        return _unavailable("Could not connect to VirusTotal.")

    except (ValueError, TypeError):
        db.rollback()
        return _unavailable(
            "VirusTotal returned an invalid response."
        )

    except Exception:
        db.rollback()
        return _unavailable(
            "VirusTotal check failed unexpectedly."
        )
