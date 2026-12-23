import os

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from . import models  # noqa: F401  (register tables)
from .config import settings
from .db import Base, engine, ensure_columns
from . import executor, scanner
from .routers import assessments, cves, real_attack, scan, servers

ensure_columns()  # add new columns to pre-existing tables first, then create any missing tables
Base.metadata.create_all(engine)
os.makedirs(settings.upload_dir, exist_ok=True)

app = FastAPI(title="VulnLoop")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Retry-After"],  # lets the browser read NVD rate-limit hints from /cves/lookup
)

api = APIRouter(prefix="/api")


@api.get("/health")
def health():
    return {
        "ok": True,
        "ai_configured": bool(settings.ai_api_key and settings.ai_model_id),
        "trivy_version": scanner.trivy_version(),
        "docker_exec_enabled": executor.docker_exec_ready(),
        "crypto_configured": bool(settings.app_secret_key),
        "live_exec_enabled": settings.enable_live_exec,
    }


api.include_router(servers.router)
api.include_router(scan.router)
api.include_router(cves.router)
api.include_router(assessments.router)
api.include_router(real_attack.router)
app.include_router(api)
app.mount("/api/uploads", StaticFiles(directory=settings.upload_dir), name="uploads")
