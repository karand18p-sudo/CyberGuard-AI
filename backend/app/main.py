
from fastapi import FastAPI

from backend.app.database import engine, Base
from backend.app import models
from backend.app.routers.investigations import router as investigations_router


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


# Register investigation API routes
app.include_router(investigations_router)
