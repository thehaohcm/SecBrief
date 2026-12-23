"""One-click REAL ATTACK from a URL.

POST /api/real-attack {url, server_id?, container_name?, cve_ids?}:
  - resolve the target server (explicit id > explicit container > URL host = registered server / running docker
    container; a local_docker Server row is created automatically for a running container named like the URL host),
  - remember the URL in the server notes (the live prompt shows `notes:` in its TARGET block -> the AI attacks it),
  - create an assessment (auto = no CVE picked: CVEs are discovered from the facts the AI records + NVD),
  - return the assessment id; the UI then loops POST /assessments/{id}/live/step until the live report is produced.
"""
import logging
import re
import threading
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import executor, live, nvd, scanner
from ..config import settings
from ..db import SessionLocal, get_db
from ..models import Assessment, Cve, Server
from ..schemas import RealAttackIn, RealAttackOut
from .servers import _csrf_guard

log = logging.getLogger("uvicorn.error")  # shows up in `docker compose logs backend`

router = APIRouter(prefix="/real-attack", tags=["real-attack"])

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")  # docker container / server name


def _find_server(db: Session, ref: str) -> Server | None:
    return db.scalar(select(Server).where(Server.container_name == ref)) or db.scalar(select(Server).where(Server.name == ref))


def _container_running(name: str) -> bool:
    if not executor.docker_exec_ready() or not _HOST_RE.match(name or ""):
        return False
    r = executor._run_local(["docker", "inspect", "-f", "{{.State.Running}}", name])
    return r["exit_code"] == 0 and r["stdout"].strip() == "true"


_PORT_MAP = re.compile(r"(?:(?:\d{1,3}(?:\.\d{1,3}){3})|\[[0-9a-fA-F:]+\]|localhost):(\d+)->(\d+)/tcp")
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def _published_port(port: int) -> tuple[str, int] | None:
    """host published port -> (container name, container port), e.g. `val-nginx-118 127.0.0.1:8088->80/tcp` ->
    ("val-nginx-118", 80). Lets `http://127.0.0.1:8088/` (a local container's host port) find the target by itself."""
    if not executor.docker_exec_ready():
        return None
    r = executor._run_local(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"])
    if r["exit_code"] != 0:
        return None
    for line in r["stdout"].splitlines():
        name, _, ports = line.partition("\t")
        for hp, cp in _PORT_MAP.findall(ports or ""):
            if int(hp) == int(port):
                return name.strip(), int(cp)
    return None


def _container_image(server: Server) -> str | None:
    """Docker image of the target container (for the Trivy scan): `docker inspect -f {{.Config.Image}}`."""
    if server.connection_type != "local_docker" or not server.container_name or not executor.docker_exec_ready():
        return None
    r = executor._run_local(["docker", "inspect", "-f", "{{.Config.Image}}", server.container_name])
    img = (r.get("stdout") or "").strip()
    return img if r.get("exit_code") == 0 and scanner.IMAGE_RE.match(img or "") else None


def _scan_image_bg(server_id: int, image: str) -> None:
    """Trivy image scan in the background: the real package CVEs (OS/libs) end up in the report as Trivy findings.
    Failures are logged only: a scan problem never blocks the attack."""
    def run() -> None:
        db = SessionLocal()
        try:
            scanner.scan(db, server_id, image=image)
        except Exception as e:  # noqa: BLE001
            log.warning("real-attack trivy scan failed server=%s image=%s err=%s", server_id, image, str(e)[:300])
        finally:
            db.close()
    threading.Thread(target=run, daemon=True).start()


@router.post("", response_model=RealAttackOut, dependencies=[Depends(_csrf_guard)])
def start_attack(body: RealAttackIn, db: Session = Depends(get_db)):
    if not settings.enable_live_exec:
        raise HTTPException(403, "Live mode is disabled. Set ENABLE_LIVE_EXEC=true in .env and restart.")
    url = (body.url or "").strip()
    p = urlparse(url if "://" in url else f"http://{url}")
    if len(url) > 2048 or p.scheme not in ("http", "https") or not p.hostname:
        raise HTTPException(400, "Invalid URL: use http(s)://host[:port][/path].")
    host = p.hostname
    loopback = host in _LOOPBACK
    probe_url = url  # the URL the AI is told to attack (differs for localhost:published-port URLs)
    note = f"target URL: {url}"

    server: Server | None = None
    if body.server_id:
        server = db.get(Server, body.server_id)
        if not server:
            raise HTTPException(404, "Server not found")
    else:
        ref = (body.container_name or "").strip() or host
        server = _find_server(db, ref)
        if server is None and _container_running(ref):  # URL host is a running docker container: register it on the fly
            server = Server(name=ref[:200], connection_type="local_docker", container_name=ref, environment="lab",
                            notes=f"docker container (auto-registered by Real Attack)\ntarget URL: {url}")
            db.add(server)
            db.flush()
        if server is None and loopback and p.port:  # http://127.0.0.1:8088/ -> the container publishing host port 8088
            hit = _published_port(p.port)
            if hit:
                ctr, cport = hit
                server = _find_server(db, ctr)
                if server is None:
                    server = Server(name=ctr[:200], connection_type="local_docker", container_name=ctr, environment="lab",
                                    notes=f"docker container (auto-registered by Real Attack: host port {p.port} -> {cport}/tcp)")
                    db.add(server)
                    db.flush()
                container_url = f"http://127.0.0.1{'' if cport == 80 else f':{cport}'}{p.path or '/'}"
                # black box hits the URL exactly as the user gave it (-network host = the host where the port is
                # published); white box runs inside the container, where the service listens on its container port.
                probe_url = url if body.attack_mode == "blackbox" else container_url
                note = (f"target URL: {url} (host port {p.port} is published by container {ctr} -> container port {cport}). "
                        f"black box: `docker run --rm --network host <image> ... {url}` hits the URL exactly as given "
                        f"(or `--network container:{ctr}` + {container_url} = container port {cport}). "
                        f"white box (shell inside the container): use {container_url}. "
                        f"Use that address in every command and PoC (rewrite PoC defaults like 127.0.0.1:19321).")
    network_only = False
    if server is None and not loopback and _HOST_RE.match(host or ""):
        # any other host (LAN name/IP, remote box, e.g. http://thehaohcm-nas-server/): a URL-only target - no container,
        # no shell inside. Registered on the fly so the user only has to type the URL.
        server = Server(name=host[:200], connection_type="local_docker", container_name=None, environment="lab",
                        notes="network-only target (auto-registered by Real Attack: no container / no shell inside)")
        db.add(server)
        db.flush()
        network_only = True
        probe_url = url
        note = (f"target URL: {url} (network-only target: NO container, no shell inside). Attack it over the network: "
                f"`docker run --rm --network host <image> ... {url}` (the host network reaches this host/URL). "
                f"Use that URL in every command and PoC (rewrite PoC defaults like 127.0.0.1:19321).")
    if server is None:
        if loopback and p.port:
            raise HTTPException(400, f"No server for '{host}:{p.port}': no running docker container publishes that host "
                                     "port. Start it, put a container name in the URL host (e.g. http://val-nginx-113:80), "
                                     "or pick a server.")
        raise HTTPException(400, f"Invalid URL host '{host}': use an IP/hostname (e.g. http://192.168.1.20/ or "
                                 "http://thehaohcm-nas-server/) or a docker container name.")
    if server.connection_type not in ("local_docker", "ssh"):
        raise HTTPException(400, f"Server '{server.name}' is in manual mode: a real attack needs local_docker or ssh.")
    if server.connection_type == "local_docker" and not server.container_name:
        network_only = True
    mode = "blackbox" if network_only else body.attack_mode  # no container = no shell inside -> black box only

    image = _container_image(server)  # for the background Trivy scan + the report metadata
    if image:
        note = f"{note} docker image: {image}."

    # replace an older `target URL:` note instead of piling contradictory instructions on the server
    keep = [ln for ln in (server.notes or "").splitlines() if not ln.strip().lower().startswith("target url:")]
    if note.strip().lower() not in "\n".join(keep).lower():
        server.notes = "\n".join(keep + [note]).strip()[-4000:]

    ids = list(dict.fromkeys(i.strip() for i in body.cve_ids if i and i.strip()))
    if ids:
        known = set(db.scalars(select(Cve.id).where(Cve.id.in_(ids))))
        unknown = [i for i in ids if i not in known]
        if unknown:
            try:
                nvd.upsert(db, unknown)
            except nvd.Expired as e:
                raise HTTPException(404, str(e))
    a = Assessment(server_id=server.id, cve_ids=ids, auto=bool(not ids),
                   attack_mode=mode)  # no triage turn: live does everything
    db.add(a)
    db.commit()
    if image and body.scan_image:  # real CVEs of the image (Trivy) -> findings in the report; never blocks the attack
        _scan_image_bg(server.id, image)
    return {
        "assessment_id": a.id, "server_id": server.id, "server_name": server.name,
        "connection_type": server.connection_type, "url": url, "probe_url": probe_url, "cve_ids": ids,
        "attack_mode": a.attack_mode, "max_rounds": settings.live_max_rounds,
    }