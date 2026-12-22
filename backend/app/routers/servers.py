from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import crypto, executor
from ..db import get_db
from ..models import Finding, Server, ServerFact
from ..schemas import ConnTest, FactIn, FactOut, FindingOut, ServerIn, ServerOut

router = APIRouter(prefix="/servers", tags=["servers"])


def _get(db: Session, server_id: int) -> Server:
    s = db.get(Server, server_id)
    if not s:
        raise HTTPException(404, "Server not found")
    return s


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Server name already exists")


@router.get("", response_model=list[ServerOut])
def list_servers(db: Session = Depends(get_db)):
    return db.scalars(select(Server).order_by(Server.name)).all()


def _csrf_guard(x_vulnloop: str | None = Header(None)) -> None:
    """Custom header forces a CORS preflight, so a hostile web page cannot fire these requests at localhost."""
    if x_vulnloop != "1":
        raise HTTPException(403, "Missing X-VulnLoop header")


def _apply_conn(s: Server, body: ServerIn) -> None:
    """Copy connection settings; secret is write-only (blank = keep) and wiped when the auth method changes."""
    data = body.model_dump(exclude={"ssh_secret"})
    prev = (s.connection_type, s.ssh_auth_type, s.ssh_host, s.ssh_port)
    for k, v in data.items():
        setattr(s, k, v)
    if s.connection_type != "ssh":
        s.ssh_host = s.ssh_user = s.ssh_auth_type = s.ssh_secret_encrypted = s.ssh_host_key = None
        s.ssh_port = 22
    if s.connection_type != "local_docker":
        s.container_name = None
    if s.connection_type == "ssh":
        if body.ssh_secret:
            try:
                s.ssh_secret_encrypted = crypto.encrypt(body.ssh_secret)
            except crypto.CryptoError as e:
                raise HTTPException(400, str(e))
        elif prev[:2] != (s.connection_type, s.ssh_auth_type):
            s.ssh_secret_encrypted = None  # method changed and no new secret: do not reuse the old one
        if prev[2:] != (s.ssh_host, s.ssh_port):
            s.ssh_host_key = None  # different endpoint: the old pin no longer applies


@router.post("", response_model=ServerOut, status_code=201)
def create_server(body: ServerIn, db: Session = Depends(get_db)):
    s = Server(name=body.name)
    _apply_conn(s, body)
    db.add(s)
    _commit(db)
    return s


@router.get("/{server_id}", response_model=ServerOut)
def get_server(server_id: int, db: Session = Depends(get_db)):
    return _get(db, server_id)


@router.put("/{server_id}", response_model=ServerOut)
def update_server(server_id: int, body: ServerIn, db: Session = Depends(get_db)):
    s = _get(db, server_id)
    _apply_conn(s, body)
    _commit(db)
    return s


@router.post("/{server_id}/test-connection", response_model=ConnTest, dependencies=[Depends(_csrf_guard)])
def test_connection(server_id: int, db: Session = Depends(get_db)):
    s = _get(db, server_id)
    res = executor.test_connection(s)  # blocking I/O: sync def runs in FastAPI's threadpool
    new_key = res.pop("new_host_key", None)
    if new_key and res["ok"]:  # TOFU: pin on first successful test
        s.ssh_host_key = new_key
        db.commit()
    res["fingerprint"] = s.ssh_host_key_fingerprint
    return res


@router.delete("/{server_id}/ssh-host-key", response_model=ServerOut, dependencies=[Depends(_csrf_guard)])
def reset_host_key(server_id: int, db: Session = Depends(get_db)):
    s = _get(db, server_id)
    s.ssh_host_key = None
    db.commit()
    return s


@router.delete("/{server_id}", status_code=204)
def delete_server(server_id: int, db: Session = Depends(get_db)):
    s = _get(db, server_id)
    db.delete(s)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Server has assessments; delete them first")
    return Response(status_code=204)


@router.get("/{server_id}/findings", response_model=list[FindingOut])
def list_findings(server_id: int, q: str = "", severity: str | None = None, db: Session = Depends(get_db)):
    _get(db, server_id)
    stmt = select(Finding).where(Finding.server_id == server_id)
    if q.strip():
        stmt = stmt.where(or_(Finding.cve_id.icontains(q.strip(), autoescape=True), Finding.pkg_name.icontains(q.strip(), autoescape=True)))
    if severity:
        stmt = stmt.where(Finding.severity == severity.upper())
    return db.scalars(stmt.order_by(Finding.cve_id, Finding.pkg_name)).all()


@router.get("/{server_id}/facts", response_model=list[FactOut])
def list_facts(server_id: int, db: Session = Depends(get_db)):
    _get(db, server_id)
    return db.scalars(select(ServerFact).where(ServerFact.server_id == server_id).order_by(ServerFact.key)).all()


@router.post("/{server_id}/facts", response_model=FactOut, status_code=201)
def upsert_fact(server_id: int, body: FactIn, db: Session = Depends(get_db)):
    _get(db, server_id)
    key = body.key.strip().lower()
    f = db.scalar(select(ServerFact).where(ServerFact.server_id == server_id, ServerFact.key == key))
    if f is None:
        f = ServerFact(server_id=server_id, key=key)
        db.add(f)
    f.value, f.raw_output, f.source_step_id = body.value, body.raw_output, None
    f.collected_at = datetime.now(timezone.utc)
    db.commit()
    return f


@router.delete("/{server_id}/facts/{fact_id}", status_code=204)
def delete_fact(server_id: int, fact_id: int, db: Session = Depends(get_db)):
    f = db.get(ServerFact, fact_id)
    if not f or f.server_id != server_id:
        raise HTTPException(404, "Fact not found")
    db.delete(f)
    db.commit()
    return Response(status_code=204)
