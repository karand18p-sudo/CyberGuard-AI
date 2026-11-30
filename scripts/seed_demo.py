
from backend.app.database import SessionLocal
from backend.app.models.investigation import Investigation
from backend.app.models.org import Organization


def seed_demo():
    db = SessionLocal()

    try:
        organization = (
            db.query(Organization)
            .filter(Organization.id == 1)
            .first()
        )

        if organization is None:
            print("Demo organization not found.")
            return

        existing_demo_count = (
            db.query(Investigation)
            .filter(
                Investigation.org_id == organization.id,
                Investigation.is_demo.is_(True),
            )
            .count()
        )

        if existing_demo_count:
            print(
                f"Demo investigations already exist: "
                f"{existing_demo_count}"
            )
            return

        demo_investigations = [
            Investigation(
                org_id=organization.id,
                title="DEMO - Suspicious Login URL",
                investigation_type="url",
                status="completed",
                risk_level="High",
                risk_score=85,
                confidence=0.95,
                summary="DEMO investigation showing a high-risk suspicious login URL.",
                is_demo=True,
            ),
            Investigation(
                org_id=organization.id,
                title="DEMO - Fake Banking Website",
                investigation_type="url",
                status="completed",
                risk_level="High",
                risk_score=92,
                confidence=0.98,
                summary="DEMO investigation showing a suspected banking website impersonation.",
                is_demo=True,
            ),
            Investigation(
                org_id=organization.id,
                title="DEMO - Suspicious Email Attachment",
                investigation_type="email",
                status="completed",
                risk_level="High",
                risk_score=78,
                confidence=0.91,
                summary="DEMO investigation showing a suspicious email with an attachment.",
                is_demo=True,
            ),
            Investigation(
                org_id=organization.id,
                title="DEMO - Urgent Account Verification Email",
                investigation_type="email",
                status="completed",
                risk_level="Medium",
                risk_score=48,
                confidence=0.87,
                summary="DEMO investigation showing an email using urgent account verification language.",
                is_demo=True,
            ),
            Investigation(
                org_id=organization.id,
                title="DEMO - Suspicious URL Redirect",
                investigation_type="url",
                status="completed",
                risk_level="Medium",
                risk_score=55,
                confidence=0.89,
                summary="DEMO investigation showing a suspicious URL redirect.",
                is_demo=True,
            ),
            Investigation(
                org_id=organization.id,
                title="DEMO - Legitimate Newsletter",
                investigation_type="email",
                status="completed",
                risk_level="Low",
                risk_score=5,
                confidence=0.96,
                summary="DEMO investigation showing a low-risk legitimate newsletter.",
                is_demo=True,
            ),
        ]

        db.add_all(demo_investigations)
        db.commit()

        print(
            f"Successfully created {len(demo_investigations)} "
            "DEMO investigations."
        )

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    seed_demo()
