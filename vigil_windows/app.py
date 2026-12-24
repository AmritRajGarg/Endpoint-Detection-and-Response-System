"""Loopback-only Windows API. No broker or external services required."""
import asyncio
import mimetypes
import queue
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr
from starlette.websockets import WebSocketDisconnect

from .auth import Accounts, COOKIE, LIFETIME
from .storage import Store
from . import operations, policies
from .response import Worker
from .windows_actions import WindowsActions
from .analytics import overview
from .behavior import Behavior

ROOT = Path(__file__).resolve().parent


class Credentials(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
    password: SecretStr = Field(min_length=1, max_length=256)


class NewUser(Credentials):
    role: Literal["admin", "analyst"] = "analyst"


class Access(BaseModel):
    disabled: bool


class Retention(BaseModel):
    days: int = Field(ge=1, le=365, strict=True)


class ExceptionBody(BaseModel):
    rule: str
    field: str
    value: str = Field(max_length=2048)
    reason: str = Field(max_length=240)


class Stream:
    def __init__(self, store, agent):
        self.store = store
        self.agent = agent
        self.clients = set()
        self.closing = False
        self.storage_error = None
        self.persisted = 0
        self.behavior = Behavior(store)
        self.service = getattr(agent,"service",False)
        self.behavior_error = None

    async def score(self):
        while not self.closing:
            try:
                if not self.storage_error and time.time()>=self.behavior.next_start+11:
                    item = await asyncio.to_thread(self.behavior.tick,self.health())
                    if item:
                        self.behavior_error = None
                        self.send({"type":"behavior","window":item})
            except (sqlite3.Error, ValueError, ArithmeticError, TypeError) as exc:
                self.behavior_error = "Scoring delayed · " + type(exc).__name__
            await asyncio.sleep(.5)

    def send(self, packet):
        for subscriber in self.clients.copy():
            if subscriber.full():
                # A slow subscriber reconnects and can replay from /api/events?after=.
                self.clients.remove(subscriber)
                while not subscriber.empty():
                    subscriber.get_nowait()
                subscriber.put_nowait({"type": "resync"})
            else:
                subscriber.put_nowait(packet)

    def health(self):
        return dict(**self.agent.snapshot(), storage=self.storage_error or "active",
                    written=self.persisted, service=self.service, behavior_error=self.behavior_error)

    async def pump(self):
        batch = []
        maintenance = time.monotonic() + 3600
        heartbeat = 0
        while not self.closing or batch or not self.agent.events.empty():
            while len(batch) < 256:
                try:
                    batch.append(self.agent.events.get_nowait())
                except queue.Empty:
                    break
            try:
                if batch:
                    rows, detections = await asyncio.to_thread(self.store.save_batch, batch)
                    self.persisted += len(rows)
                    batch.clear()
                    self.send({"type": "events", "events": rows})
                    if detections:
                        self.send({"type": "detections", "alerts": detections})
                    for row in rows:
                        if row["source"] == "Defender" and row["details"].get("event_id") in (1006, 1116):
                            self.send({"type": "alert", "event": row})
                if time.monotonic() >= maintenance:
                    await asyncio.to_thread(self.store.clean)
                    maintenance = time.monotonic() + 3600
                self.storage_error = None
            except sqlite3.Error as exc:
                self.storage_error = f"Write failed ({type(exc).__name__})"
                if self.closing:
                    raise
                await asyncio.sleep(1)
            if time.monotonic() >= heartbeat:
                self.send({"type": "heartbeat", "health": self.health()})
                heartbeat = time.monotonic() + 1
            await asyncio.sleep(0.1 if self.agent.events.empty() else 0)


def create_app(store: Store, agent, port: int):
    accounts = Accounts(store)
    stream = Stream(store, agent)
    worker = None if stream.service else Worker(store, WindowsActions(store.path.parent))
    cookie = COOKIE+"_service" if stream.service else COOKIE
    host = f"127.0.0.1:{port}"
    origin = "http://" + host

    @asynccontextmanager
    async def lifespan(app):
        await asyncio.to_thread(store.clean)
        if worker:
            await asyncio.to_thread(worker.recover)
            worker.stop = False
            responder = asyncio.create_task(worker.run(stream.send))
        else:
            from .response import configure
            await asyncio.to_thread(configure,store,"Vigil","Monitor")
        agent.start()
        writer = asyncio.create_task(stream.pump())
        scoring = asyncio.create_task(stream.score())
        try:
            yield
        finally:
            if worker:
                worker.stop = True
            await asyncio.to_thread(agent.close)
            stream.closing = True
            await writer
            await scoring
            if worker:
                await responder

    app = FastAPI(title="Vigil Windows", lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url=None)
    # Windows file associations can otherwise serve modules as plain text.
    mimetypes.add_type("text/javascript", ".js")
    app.mount("/ui", StaticFiles(directory=ROOT / "ui"), name="ui")
    summary_cache = {}
    summary_lock = asyncio.Lock()

    async def summary(span):
        async with summary_lock:
            timestamp = int(time.time())
            if span not in summary_cache or summary_cache[span]["now"] != timestamp:
                summary_cache[span] = await asyncio.to_thread(overview, store, span, timestamp)
            return summary_cache[span]

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError):
        # Never echo credentials from invalid requests.
        return JSONResponse({"detail": "Invalid input. Check the field values."}, status_code=422)

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        headers = request.headers
        if headers.get("host") != host or headers.get("origin", origin) != origin:
            return JSONResponse({"detail": "Use the local Vigil address."}, status_code=403)
        if headers.get("sec-fetch-site") == "cross-site" and (
                request.method != "GET" or request.url.path.startswith("/api/")):
            return JSONResponse({"detail": "Cross-site request blocked."}, status_code=403)
        if stream.service and request.method!="GET" and request.url.path.startswith("/api/responses"):
            return JSONResponse({"detail":"Service mode monitors only. Use desktop Vigil for Windows actions."},
                                status_code=403)
        if request.method != "GET":
            if headers.get("content-type", "").split(";")[0] != "application/json":
                return JSONResponse({"detail": "JSON body required."}, status_code=415)
            size = headers.get("content-length", "")
            cap = 32768 if request.url.path.startswith(("/api/rules/","/api/intel/")) else 8192
            if not size.isdigit() or len(size) > 5 or int(size) > cap:
                return JSONResponse({"detail": "Invalid request size."}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        scripts = "'unsafe-inline'" if request.url.path == "/preview" else "'self'"
        response.headers["Content-Security-Policy"] = (
            f"default-src 'none'; script-src {scripts}; style-src 'self' 'unsafe-inline'; "
            f"connect-src 'self' ws://{host}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        return response

    def user(request: Request):
        actor = accounts.resolve(request.cookies.get(cookie))
        if not actor:
            raise HTTPException(401, "Sign in to continue.")
        return actor

    def admin(actor=Depends(user)):
        if actor["role"] != "admin":
            store.log(actor["name"], "access.denied", "admin")
            raise HTTPException(403, "Administrator access required.")
        return actor

    @app.get("/")
    def console():
        return FileResponse(ROOT / "console.html")

    @app.get("/preview")
    def preview(actor=Depends(user)):
        store.log(actor["name"], "demo.open")
        return FileResponse(ROOT.parent / "dashboard.html")

    @app.get("/health")
    def health():
        return {"mode": "windows", "storage": stream.storage_error or "active","service":stream.service}

    @app.post("/api/login")
    def login(credentials: Credentials, response: Response):
        token = accounts.login(credentials.name, credentials.password.get_secret_value())
        if not token:
            raise HTTPException(401, "Sign-in failed. After repeated attempts, wait one minute.")
        response.set_cookie(cookie, token, httponly=True, samesite="strict", max_age=LIFETIME)
        return dict(accounts.resolve(token),service=stream.service)

    @app.get("/api/me")
    def identity(actor=Depends(user)):
        return dict(actor,service=stream.service)

    @app.post("/api/logout")
    def logout(request: Request, response: Response, actor=Depends(user)):
        accounts.logout(actor["name"], request.cookies[cookie])
        response.delete_cookie(cookie)
        return {"signed_out": True}

    @app.post("/api/sessions/revoke")
    def revoke(request: Request, actor=Depends(user)):
        return {"removed":accounts.revoke_others(actor["name"],request.cookies[cookie])}

    @app.get("/api/users")
    def users(actor=Depends(admin)):
        store.log(actor["name"], "users.read")
        return accounts.users()

    @app.post("/api/users", status_code=201)
    def add_user(body: NewUser, actor=Depends(admin)):
        try:
            accounts.create(actor["name"], body.name, body.password.get_secret_value(), body.role)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"created": body.name.lower()}

    @app.patch("/api/users/{name}")
    def change_user(name: str, body: Access, actor=Depends(admin)):
        try:
            accounts.set_disabled(actor["name"], name, body.disabled)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"disabled": body.disabled}

    @app.get("/api/audit")
    def audit_log(limit: int = Query(100, ge=1, le=500), actor=Depends(admin)):
        store.log(actor["name"], "audit.read")
        return store.actions(limit)

    @app.get("/api/settings")
    def settings(actor=Depends(admin)):
        return {"days": store.retention()}

    @app.put("/api/settings")
    def update_settings(body: Retention, actor=Depends(admin)):
        store.set_retention(actor["name"], body.days)
        return {"days": store.retention()}

    @app.get("/api/health")
    def sensors(actor=Depends(user)):
        return stream.health()

    @app.get("/api/overview")
    async def read_overview(span: int = 60, actor=Depends(user)):
        if span not in (60, 300, 3600):
            raise HTTPException(422, "Use 60, 300 or 3600 seconds.")
        return await summary(span)

    @app.get("/api/events")
    def events(limit: int = Query(100, ge=1, le=500), before: int | None = None,
               after: int | None = None, category: str | None = None, source: str | None = None,
               pid: int | None = None, start: float | None = None, end: float | None = None,
               severity: Literal["info", "low", "medium", "high", "critical"] | None = None,
               actor=Depends(user)):
        store.log(actor["name"], "events.read", f"limit={limit}")
        return store.history(limit, before, after, category, pid, source, start, end, severity)

    @app.get("/api/rules")
    def rules(actor=Depends(user)):
        return policies.catalog(store)

    @app.get("/api/alerts")
    def alerts(limit: int = Query(100, ge=1, le=500), before: int | None = None,
               severity: Literal["low", "medium", "high", "critical"] | None = None,
               start: float | None = None,
               actor=Depends(user)):
        store.log(actor["name"], "alerts.read")
        return store.alerts(limit, before, severity, start)

    @app.get("/api/alerts/{number}/evidence")
    def evidence(number: int, actor=Depends(user)):
        records = store.evidence(number)
        if records is None:
            raise HTTPException(404, "Unknown alert")
        store.log(actor["name"], "evidence.read", str(number))
        return records

    @app.get("/api/allowlist")
    def exceptions(actor=Depends(admin)):
        return store.allowlist()

    @app.post("/api/allowlist", status_code=201)
    def allow(body: ExceptionBody, actor=Depends(admin)):
        try:
            return {"id": store.allow(actor["name"], **body.model_dump())}
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/allowlist/{number}")
    def remove(number: int, actor=Depends(admin)):
        if not store.remove_exception(actor["name"], number):
            raise HTTPException(404, "Unknown exception")
        return {"removed": number}

    @app.get("/api/processes")
    def processes(actor=Depends(user)):
        store.log(actor["name"], "processes.read")
        return list(agent.processes.values())

    @app.get("/api/network")
    def network(actor=Depends(user)):
        store.log(actor["name"], "network.read")
        return list(agent.network.values())

    @app.websocket("/ws")
    async def live(socket: WebSocket):
        token = socket.cookies.get(cookie)
        if socket.headers.get("host") != host or socket.headers.get("origin") != origin:
            await socket.close(code=1008)
            return
        actor = await asyncio.to_thread(accounts.resolve, token)
        if not actor:
            await socket.close(code=1008)
            return
        await socket.accept()
        view = socket.query_params.get("view", "events")
        span = socket.query_params.get("span", "60")
        span = int(span) if span in ("60", "300", "3600") else 60
        inventory = None
        subscriber = asyncio.Queue(maxsize=16)
        stream.clients.add(subscriber)
        try:
            await asyncio.to_thread(store.log, actor["name"], "stream.open",
                                    view if view in ("events", "processes", "network", "audit", "alerts",
                                                     "rules", "overview", "changes", "health", "incidents",
                                                     "intel", "response", "settings","behavior") else "events")
            await socket.send_json({"type": "heartbeat", "health": stream.health()})
            if view == "overview":
                await socket.send_json({"type": "overview", "summary": await summary(span)})
            while True:
                packet = await subscriber.get()
                if packet["type"] == "heartbeat" and not await asyncio.to_thread(accounts.resolve, token):
                    await socket.close(code=1008)
                    return
                if packet["type"] == "heartbeat" and view in ("processes", "network"):
                    latest = agent.processes if view == "processes" else agent.network
                    if latest != inventory:
                        inventory = latest
                        await asyncio.wait_for(socket.send_json({
                            "type": "inventory", "view": view, "rows": list(latest.values())
                        }), 5)
                if packet["type"] == "heartbeat" and view == "overview":
                    await socket.send_json({"type": "overview", "summary": await summary(span)})
                if packet["type"] == "events" and view == "changes":
                    changes = [r for r in packet["events"] if r["category"] in ("file", "registry")]
                    if changes:
                        await asyncio.wait_for(socket.send_json({"type": "events", "events": changes}), 5)
                    continue
                if packet["type"] == "events" and view != "events":
                    continue
                await asyncio.wait_for(socket.send_json(packet), 5)
                if packet["type"] == "resync":
                    await socket.close(code=1013)
                    return
        except (WebSocketDisconnect, OSError, asyncio.TimeoutError):
            return
        finally:
            stream.clients.discard(subscriber)
            await asyncio.to_thread(store.log, actor["name"], "stream.close")

    operations.register(app, store, user, admin, stream)
    return app
