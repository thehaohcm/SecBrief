import os

from sqlalchemy import create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


_url = make_url(settings.database_url)
if _url.get_backend_name() == "sqlite" and _url.database:
    os.makedirs(os.path.dirname(os.path.abspath(_url.database)), exist_ok=True)

engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})


@event.listens_for(engine, "connect")
def _enable_fk(conn, _):
    cur = conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.close()


SessionLocal = sessionmaker(engine)

# Columns added after v1/v2 (create_all never alters existing tables). Keep in sync with models.py.
_ADDED_COLUMNS = {
    "servers": [
        ("connection_type", "TEXT NOT NULL DEFAULT 'manual'"),
        ("container_name", "TEXT"),
        ("ssh_host", "TEXT"),
        ("ssh_port", "INTEGER NOT NULL DEFAULT 22"),
        ("ssh_user", "TEXT"),
        ("ssh_auth_type", "TEXT"),
        ("ssh_secret_encrypted", "TEXT"),
        ("ssh_host_key", "TEXT"),
    ],
    "assessments": [
        ("live_status", "TEXT"),
        ("live_report", "JSON"),
        ("auto", "INTEGER NOT NULL DEFAULT 0"),
        ("attack_mode", "TEXT NOT NULL DEFAULT 'whitebox'"),  # blackbox | whitebox
        ("live_max_rounds", "INTEGER"),  # live round cap of the run (kept so an old report never shows a new cap)
    ],
    "live_steps": [
        ("facts", "JSON"),  # facts recorded in the round (shown in the panel + exported); old rows stay NULL
    ],
}


def ensure_columns() -> None:
    """Idempotent, additive-only SQLite migration. Existing rows keep their data and get the defaults.
    ponytail: cannot rename/drop columns; switch to Alembic when that is needed."""
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in _ADDED_COLUMNS.items():
            if not insp.has_table(table):
                continue  # fresh DB: create_all builds the full table
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name not in have:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def get_db():
    with SessionLocal() as db:
        yield db
