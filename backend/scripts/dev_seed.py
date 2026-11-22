
from backend.app.database import SessionLocal
from backend.app.models.org import Organization
from backend.app.models.user import User
from backend.app.models.investigation import Investigation
from backend.app.models.evidence import Evidence
from backend.app.services.evidence import add_evidence


def seed_database():
    db = SessionLocal()

    try:
        # 1. Create organization
        org = db.query(Organization).filter_by(
            name="CyberGuard Demo Organization"
        ).first()

        if not org:
            org = Organization(name="CyberGuard Demo Organization")
            db.add(org)
            db.commit()
            db.refresh(org)

        # 2. Create user
        user = db.query(User).filter_by(
            org_id=org.id,
            email="admin@cyberguard.local"
        ).first()

        if not user:
            user = User(
                org_id=org.id,
                name="Demo Admin",
                email="admin@cyberguard.local",
                password_hash="development-only-placeholder",
                role="admin"
            )
            db.add(user)
            db.commit()

        # 3. Create investigation
        investigation = db.query(Investigation).filter_by(
            org_id=org.id,
            title="Demo Suspicious URL Investigation"
        ).first()

        if not investigation:
            investigation = Investigation(
                org_id=org.id,
                title="Demo Suspicious URL Investigation",
                investigation_type="url",
                status="completed",
                risk_level="high",
                risk_score=85.0,
                confidence=0.90,
                summary="Demo investigation for evidence testing."
            )
            db.add(investigation)
            db.commit()
            db.refresh(investigation)

        # 4. Create three evidence records
        evidence_count = db.query(Evidence).filter_by(
            org_id=org.id,
            investigation_id=investigation.id
        ).count()

        if evidence_count == 0:
            sample_evidence = [
                {
                    "agent": "URL Analysis Agent",
                    "tool": "Domain Lookup",
                    "code": "DOMAIN_SUSPICIOUS",
                    "source": "Demo domain lookup",
                    "observation": "The domain has suspicious registration characteristics.",
                    "status": "confirmed"
                },
                {
                    "agent": "URL Analysis Agent",
                    "tool": "SSL Checker",
                    "code": "SSL_INVALID",
                    "source": "Demo SSL check",
                    "observation": "The SSL certificate could not be verified.",
                    "status": "confirmed"
                },
                {
                    "agent": "Threat Intelligence Agent",
                    "tool": "Reputation Checker",
                    "code": "REPUTATION_HIGH_RISK",
                    "source": "Demo reputation check",
                    "observation": "The sample URL has a high-risk reputation in this demo.",
                    "status": "confirmed"
                }
            ]

            for item in sample_evidence:
                add_evidence(
                    db=db,
                    investigation_id=investigation.id,
                    org_id=org.id,
                    **item
                )

        print("Seed completed successfully!")
        print(f"Organization ID: {org.id}")
        print(f"User ID: {user.id}")
        print(f"Investigation ID: {investigation.id}")

        print("\nEvidence records:")
        records = db.query(Evidence).filter_by(
            investigation_id=investigation.id,
            org_id=org.id
        ).order_by(Evidence.id).all()

        for record in records:
            print(f"{record.evidence_code}: {record.observation}")

    finally:
        db.close()


if __name__ == "__main__":
    seed_database()
