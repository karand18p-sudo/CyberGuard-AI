
from fastapi import FastAPI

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
