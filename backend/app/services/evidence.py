
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.models.evidence import Evidence


def add_evidence(
    db: Session,
    investigation_id: int,
    org_id: int,
    agent: str,
    tool: str,
    code: str,
    source: str,
    observation: str,
    status: str
):
    evidence_count = (
        db.query(func.count(Evidence.id))
        .filter(
            Evidence.investigation_id == investigation_id,
            Evidence.org_id == org_id
        )
        .scalar()
    )

    evidence = Evidence(
        org_id=org_id,
        investigation_id=investigation_id,
        evidence_code=f"EV-{evidence_count + 1}",
        agent=agent,
        tool=tool,
        code=code,
        source=source,
        observation=observation,
        status=status
    )

    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    return evidence
