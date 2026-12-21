import os

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from . import models  # noqa: F401  (register tables)
from .config import settings
from .db import Base, engine
from .routers import assessments, cves, servers

Base.metadata.create_all(engine)  # ponytail: no migrations; add Alembic when the schema first changes
os.makedirs(settings.upload_dir, exist_ok=True)

app = FastAPI(title="VulnLoop")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)

api = APIRouter(prefix="/api")


@api.get("/health")
def health():
    return {"ok": True, "ai_configured": bool(settings.ai_api_key and settings.ai_model_id)}


api.include_router(servers.router)
api.include_router(cves.router)
api.include_router(assessments.router)
app.include_router(api)
app.mount("/api/uploads", StaticFiles(directory=settings.upload_dir), name="uploads")
