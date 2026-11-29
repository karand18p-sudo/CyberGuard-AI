
from fastapi import FastAPI
from pathlib import Path
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from backend.app.database import engine, Base
from backend.app import models
from backend.app.routers.investigations import router as investigations_router
from backend.app.routers.dashboard import router as dashboard_router


# Create database tables
Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="CyberGuard AI",
    description="AI-powered cybersecurity threat detection and analysis platform",
    version="0.1.0",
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