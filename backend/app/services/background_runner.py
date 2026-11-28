
from sqlalchemy.orm import sessionmaker

from backend.app.services.workflow_service import (
    run_investigation_workflow,
)


def execute_background_investigation(
    session_factory: sessionmaker,
    investigation_id: int,
    org_id: int,
    investigation_type: str,
    url: str | None = None,
    raw_email: str | None = None,
) -> None:
    """Execute an investigation using an independent database session."""

    db = session_factory()

    try:
        run_investigation_workflow(
            db=db,
            investigation_id=investigation_id,
            org_id=org_id,
            investigation_type=investigation_type,
            url=url,
            raw_email=raw_email,
        )
    except Exception:
        # workflow_service already records the failed status.
        # Do not expose internal exception details to the frontend.
        pass
    finally:
        db.close()
