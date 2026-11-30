
from fastapi import (
    FastAPI,
    Depends,
    Header,
    HTTPException,
    Request,
)
from pathlib import Path
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.templating import Jinja2Templates
from jinja2 import (
    Environment,
    FileSystemLoader,
    select_autoescape,
)

from backend.app.database import engine, Base, get_db
from backend.app import models
from backend.app.routers.investigations import router as investigations_router
from backend.app.routers.dashboard import router as dashboard_router
from backend.app.models.investigation import Investigation
from backend.app.models.evidence import Evidence


# Create database tables
Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="CyberGuard AI",
    description="AI-powered cybersecurity threat detection and analysis platform",
    version="0.1.0",
)


# Jinja2 report templates with automatic HTML escaping
TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"

templates = Jinja2Templates(
    env=Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "project": "CyberGuard AI",
        "version": "0.1.0",
    }


# Register API routes
app.include_router(investigations_router)
app.include_router(dashboard_router)


@app.get(
    "/api/investigations/{investigation_id}/report",
    response_class=HTMLResponse,
)
def investigation_report(
    request: Request,
    investigation_id: int,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Render an investigation report."""

    investigation = (
        db.query(Investigation)
        .filter(
            Investigation.id == investigation_id,
            Investigation.org_id == org_id,
        )
        .first()
    )

    if investigation is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found.",
        )

    evidence_records = (
        db.query(Evidence)
        .filter(
            Evidence.investigation_id == investigation_id,
            Evidence.org_id == org_id,
        )
        .order_by(Evidence.id)
        .all()
    )

    return templates.TemplateResponse(
        request=request,
        name="report.html",
        context={
            "investigation": investigation,
            "evidence": evidence_records,
        },
    )


# Serve CyberGuard AI frontend
FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_DIR),
    name="static",
)


@app.get("/", include_in_schema=False)
def frontend_home():
    return RedirectResponse(url="/static/index.html")
