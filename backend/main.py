"""
PacketScope — FastAPI Backend
Single file server: REST API + WebSocket + Auth + Static files
Run: uvicorn main:app --reload --port 8000
"""

import asyncio
import json
import time
import bcrypt
from pathlib import Path
from typing import Optional

from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect,
    HTTPException, Depends, status, BackgroundTasks
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from jose import JWTError, jwt
from pydantic import BaseModel

import db
import rules as rule_engine
from engine import PacketEngine

# ── Config ────────────────────────────────────────────────────────────────────
SECRET_KEY = "packetscope-secret-key-change-in-production-2024"
ALGORITHM  = "HS256"
TOKEN_EXPIRE_HOURS = 12

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

# Single admin user — password: "admin123"
# To change: python -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
ADMIN = {
    "username": "admin",
    "password_hash": bcrypt.hashpw(b"admin123", bcrypt.gensalt()).decode()
}

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(title="PacketScope API", version="2.0.0", docs_url="/api/docs")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)

# ── Global state ──────────────────────────────────────────────────────────────
packet_queue: asyncio.Queue = asyncio.Queue(maxsize=2000)
engine = PacketEngine(packet_queue)
ws_clients: list[WebSocket] = []

# ── Auth ──────────────────────────────────────────────────────────────────────
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

def make_token(username: str) -> str:
    payload = {
        "sub": username,
        "exp": time.time() + TOKEN_EXPIRE_HOURS * 3600
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str = Depends(oauth2_scheme)) -> str:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

# ── Pydantic models ───────────────────────────────────────────────────────────
class RuleCreate(BaseModel):
    type:        str          # ip | domain | app | port | protocol
    value:       str
    action:      str          # block | allow | log
    priority:    int = 5
    description: str = ""

class PcapLoad(BaseModel):
    filepath: str

# ── WebSocket broadcaster ─────────────────────────────────────────────────────
async def broadcast_loop():
    """Reads from packet_queue and sends to all connected WebSocket clients."""
    while True:
        try:
            pkt = await asyncio.wait_for(packet_queue.get(), timeout=1.0)
            if not ws_clients:
                continue
            msg = json.dumps(pkt)
            dead = []
            for ws in ws_clients[:]:
                try:
                    await ws.send_text(msg)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                if ws in ws_clients:
                    ws_clients.remove(ws)
        except asyncio.TimeoutError:
            # Send heartbeat ping to keep connections alive
            if ws_clients:
                ping = json.dumps({"type": "ping", "ts": time.time()})
                dead = []
                for ws in ws_clients[:]:
                    try:
                        await ws.send_text(ping)
                    except Exception:
                        dead.append(ws)
                for ws in dead:
                    if ws in ws_clients:
                        ws_clients.remove(ws)

# ── Startup / Shutdown ────────────────────────────────────────────────────────
# @app.on_event("startup")
# async def startup():
#     db.init_db()
#     asyncio.create_task(broadcast_loop())
#     # Start simulation automatically
#     asyncio.create_task(engine.start_simulation(pps=6))
#     print("[PacketScope] Server ready → http://localhost:8000")





# ── Path to your real PCAP file ───────────────────────────────────────────────
# Change this to wherever your test_dpi.pcap file actually is
# Use double backslashes \\ on Windows
PCAP_FILE = r"E:\PROJECTS\DPI_Project\Packet_analyzeClaude\netsentry-dpi\test_dpi.pcap"

@app.on_event("startup")
async def startup():
    db.init_db()
    asyncio.create_task(broadcast_loop())

    # Load real PCAP packets first (if file exists)
    from pathlib import Path
    if Path(PCAP_FILE).exists():
        print(f"[PacketScope] Loading real PCAP → {PCAP_FILE}")
        asyncio.create_task(engine.load_pcap(PCAP_FILE))
    else:
        print(f"[PacketScope] PCAP not found at {PCAP_FILE} — skipping")

    # Always run simulation alongside (continuous live traffic)
    asyncio.create_task(engine.start_simulation(pps=6))
    print("[PacketScope] Server ready → http://localhost:8000")









@app.on_event("shutdown")
async def shutdown():
    engine.stop()

# ── WebSocket endpoint ────────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.append(ws)
    # Send last 30 packets immediately so dashboard isn't empty on connect
    recent = db.get_packets(limit=30)
    for pkt in reversed(recent):
        try:
            await ws.send_text(json.dumps(pkt))
        except Exception:
            break
    try:
        while True:
            await ws.receive_text()   # keep connection open, ignore client messages
    except WebSocketDisconnect:
        pass
    finally:
        if ws in ws_clients:
            ws_clients.remove(ws)

# ── Auth routes ───────────────────────────────────────────────────────────────
@app.post("/api/auth/login")
async def login(form: OAuth2PasswordRequestForm = Depends()):
    if form.username != ADMIN["username"]:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if not bcrypt.checkpw(form.password.encode(), ADMIN["password_hash"].encode()):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {
        "access_token": make_token(form.username),
        "token_type": "bearer",
        "username": form.username,
    }

@app.get("/api/auth/me")
async def me(user: str = Depends(verify_token)):
    return {"username": user, "role": "admin"}

# ── Stats ─────────────────────────────────────────────────────────────────────
@app.get("/api/stats")
async def get_stats(user: str = Depends(verify_token)):
    stats = db.get_summary_stats()
    stats["active_clients"] = len(ws_clients)
    stats["engine_running"] = engine.running
    stats["unseen_alerts"]  = db.unseen_alert_count()
    return stats

# ── Packets ───────────────────────────────────────────────────────────────────
@app.get("/api/packets")
async def get_packets(
    limit:    int = 200,
    offset:   int = 0,
    src_ip:   str = None,
    dst_ip:   str = None,
    protocol: str = None,
    action:   str = None,
    app:      str = None,
    domain:   str = None,
    user: str = Depends(verify_token),
):
    filters = {
        k: v for k, v in {
            "src_ip": src_ip, "dst_ip": dst_ip,
            "protocol": protocol, "action": action,
            "app": app, "domain": domain,
        }.items() if v
    }
    packets = db.get_packets(limit=limit, offset=offset, filters=filters or None)
    total   = db.get_packet_count(filters=filters or None)
    return {"packets": packets, "total": total, "limit": limit, "offset": offset}

# ── Rules ─────────────────────────────────────────────────────────────────────
@app.get("/api/rules")
async def get_rules(user: str = Depends(verify_token)):
    return db.get_rules()

@app.post("/api/rules", status_code=201)
async def add_rule(body: RuleCreate, user: str = Depends(verify_token)):
    valid_types   = {"ip", "domain", "app", "port", "protocol"}
    valid_actions = {"block", "allow", "log"}
    if body.type not in valid_types:
        raise HTTPException(400, f"type must be one of {valid_types}")
    if body.action not in valid_actions:
        raise HTTPException(400, f"action must be one of {valid_actions}")
    rule = db.add_rule(body.type, body.value, body.action, body.priority, body.description)
    rule_engine.invalidate_cache()
    return rule

@app.delete("/api/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: int, user: str = Depends(verify_token)):
    db.delete_rule(rule_id)
    rule_engine.invalidate_cache()

@app.patch("/api/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: int, user: str = Depends(verify_token)):
    rule = db.toggle_rule(rule_id)
    rule_engine.invalidate_cache()
    return rule

# ── Alerts ────────────────────────────────────────────────────────────────────
@app.get("/api/alerts")
async def get_alerts(limit: int = 50, user: str = Depends(verify_token)):
    alerts = db.get_alerts(limit=limit)
    db.mark_alerts_seen()
    return alerts

# ── Engine control ────────────────────────────────────────────────────────────
@app.post("/api/engine/stop")
async def stop_engine(user: str = Depends(verify_token)):
    engine.stop()
    return {"status": "stopped"}

@app.post("/api/engine/start")
async def start_engine(user: str = Depends(verify_token)):
    if not engine.running:
        asyncio.create_task(engine.start_simulation(pps=6))
    return {"status": "running"}

@app.post("/api/engine/pcap")
async def load_pcap(body: PcapLoad, background_tasks: BackgroundTasks,
                    user: str = Depends(verify_token)):
    path = Path(body.filepath)
    if not path.exists():
        raise HTTPException(404, f"File not found: {body.filepath}")
    engine.stop()
    background_tasks.add_task(engine.load_pcap, str(path))
    return {"status": "loading", "file": str(path)}

# ── Export ────────────────────────────────────────────────────────────────────
@app.get("/api/export/csv")
async def export_csv(user: str = Depends(verify_token)):
    from fastapi.responses import StreamingResponse
    import io, csv
    packets = db.get_packets(limit=5000)
    output  = io.StringIO()
    writer  = csv.DictWriter(output, fieldnames=[
        "id","ts","src_ip","dst_ip","src_port","dst_port",
        "protocol","app","domain","action","bytes","flags"
    ])
    writer.writeheader()
    writer.writerows(packets)
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=packets.csv"}
    )

@app.get("/api/export/json")
async def export_json(user: str = Depends(verify_token)):
    from fastapi.responses import Response
    packets = db.get_packets(limit=5000)
    return Response(
        content=json.dumps(packets, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=packets.json"}
    )

# ── Serve frontend ────────────────────────────────────────────────────────────
# Static assets (JS, CSS)
if (FRONTEND_DIR / "static").exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR / "static")), name="static")

@app.get("/login")
async def serve_login():
    return FileResponse(str(FRONTEND_DIR / "login.html"))

@app.get("/")
async def serve_dashboard():
    return FileResponse(str(FRONTEND_DIR / "index.html"))

# Catch-all so browser refresh works on any route
@app.get("/{full_path:path}")
async def catch_all(full_path: str):
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return FileResponse(str(index))
    return {"detail": "not found"}