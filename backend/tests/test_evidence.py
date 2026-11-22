
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.database import Base
from backend.app.models.org import Organization
from backend.app.models.investigation import Investigation
from backend.app.services.evidence import add_evidence


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine
    )

    session = TestingSessionLocal()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_investigation(db, org_id, title):
    investigation = Investigation(
        org_id=org_id,
        title=title,
        investigation_type="url",
        status="completed"
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    return investigation


def test_evidence_ids_increment(db):
    org = Organization(name="Test Organization")
    db.add(org)
    db.commit()
    db.refresh(org)

    investigation = create_investigation(
        db, org.id, "First Investigation"
    )

    first = add_evidence(
        db, investigation.id, org.id,
        "URL Agent", "Domain Lookup", "DOMAIN_CHECK",
        "Test Source", "First observation", "confirmed"
    )

    second = add_evidence(
        db, investigation.id, org.id,
        "URL Agent", "SSL Checker", "SSL_CHECK",
        "Test Source", "Second observation", "confirmed"
    )

    assert first.evidence_code == "EV-1"
    assert second.evidence_code == "EV-2"


def test_each_investigation_starts_numbering_at_one(db):
    org = Organization(name="Test Organization")
    db.add(org)
    db.commit()
    db.refresh(org)

    first_investigation = create_investigation(
        db, org.id, "First Investigation"
    )

    second_investigation = create_investigation(
        db, org.id, "Second Investigation"
    )

    first_evidence = add_evidence(
        db, first_investigation.id, org.id,
        "URL Agent", "Domain Lookup", "DOMAIN_CHECK",
        "Test Source", "First observation", "confirmed"
    )

    second_evidence = add_evidence(
        db, second_investigation.id, org.id,
        "URL Agent", "Domain Lookup", "DOMAIN_CHECK",
        "Test Source", "Second investigation observation", "confirmed"
    )

    assert first_evidence.evidence_code == "EV-1"
    assert second_evidence.evidence_code == "EV-1"


def test_evidence_keeps_correct_org_id(db):
    org = Organization(name="Test Organization")
    db.add(org)
    db.commit()
    db.refresh(org)

    investigation = create_investigation(
        db, org.id, "Organization Test"
    )

    evidence = add_evidence(
        db, investigation.id, org.id,
        "URL Agent", "Domain Lookup", "DOMAIN_CHECK",
        "Test Source", "Organization verification", "confirmed"
    )

    assert evidence.org_id == org.id
