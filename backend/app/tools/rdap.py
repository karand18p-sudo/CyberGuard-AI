
from datetime import datetime, timezone

import httpx
from sqlalchemy import true


RDAP_BASE_URL = "https://rdap.org/domain/"


def get_domain_age(domain: str) -> dict:
    """
    Check domain registration date using RDAP.
    Returns evidence about domain age.
    """
    try:
        response = httpx.get(
            f"{RDAP_BASE_URL}{domain}",
            timeout=8.0,
            follow_redirects=true,
        )

        response.raise_for_status()
        data = response.json()

        registration_date = None

        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                registration_date = event.get("eventDate")
                break

        if not registration_date:
            return {
                "evidence_code": "DOMAIN_AGE_UNAVAILABLE",
                "domain": domain,
                "registration_date": None,
                "age_days": None,
            }

        registered = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        age_days = (datetime.now(timezone.utc) - registered).days

        if age_days < 0:
            return {
                "evidence_code": "DOMAIN_AGE_UNAVAILABLE",
                "domain": domain,
                "registration_date": registration_date,
                "age_days": None,
            }

        return {
            "evidence_code": (
                "DOMAIN_NEW_UNDER_30D" if age_days < 30
                else "DOMAIN_AGE_UNAVAILABLE"
                if age_days is None
                else "DOMAIN_AGE_AVAILABLE"
            ),
            "domain": domain,
            "registration_date": registration_date,
            "age_days": age_days,
        }

    except (httpx.HTTPError, ValueError, KeyError):
        return {
            "evidence_code": "DOMAIN_AGE_UNAVAILABLE",
            "domain": domain,
            "registration_date": None,
            "age_days": None,
        }
