"""FastAPI ingestion, Kafka consumer and dashboard API. Run one worker per ledger."""
import asyncio
import json
import os
import re
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ValidationError

from detection import Process, RULES
from ledger import Ledger
from response import dispatcher

TOPIC = "edr.process.v1"


async def consume(consumer, ledger):
    while True:
        batches = await consumer.getmany(timeout_ms=500, max_records=250)
        for partition, records in batches.items():
            for record in records:
                try:
                    if not record.value:
                        raise ValueError("Empty event")
                    event = Process.model_validate_json(record.value)
                    if record.key != event.endpoint.encode():
                        raise ValueError("Mismatched endpoint")
                except (ValidationError, ValueError):
                    with ledger.db:
                        ledger.db.execute("INSERT OR IGNORE INTO rejected VALUES (?,?)",
                                          (record.partition, record.offset))
                else:
                    ledger.record(event)
            if records:
                await consumer.commit({partition: records[-1].offset + 1})


def configuration():
    analyst = os.environ["ANALYST_KEY"]
    agents = json.loads(os.environ["AGENT_KEYS"])
    keys = [analyst, *agents.values()]
    if not agents or len(set(keys)) != len(keys) or any(
            not isinstance(k, str) or not k.isascii() or len(k) < 24 for k in keys):
        raise ValueError("Use distinct random keys of at least 24 ASCII characters")
    machines = {}
    token = ""
    if os.getenv("ISOLATION") == "defender":
        machines = json.loads(os.environ["DEFENDER_IDS"])
        token = os.environ["DEFENDER_TOKEN"]
        if not machines or not token or any(host not in agents or not re.fullmatch(
                "[0-9a-fA-F]{40}", mid) for host, mid in machines.items()):
            raise ValueError("Configure a Defender token and enrolled machine IDs")
    webhook = os.environ.get("ALERT_WEBHOOK", "")
    if webhook and not webhook.startswith("https://"):
        raise ValueError("An HTTPS alert webhook is required")
    return analyst, agents, machines, token, webhook


@asynccontextmanager
async def lifespan(app):
    demo = os.getenv("EDR_DEMO") == "1"
    broker = os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")
    if demo:
        analyst, agents, machines, token, webhook = "", {}, {}, "", ""
    else:
        analyst, agents, machines, token, webhook = configuration()
    exceptions = [] if demo else json.loads(os.getenv("LINUX_ALLOWLIST") or "[]")
    if not isinstance(exceptions, list):
        raise ValueError("LINUX_ALLOWLIST must be a JSON array")
    ledger = Ledger(":memory:" if demo else os.getenv("EDR_DB", "edr.db"), machines, webhook, exceptions)
    app.state.ledger = ledger
    app.state.analyst = analyst
    app.state.agents = agents
    app.state.demo = demo
    producer = consumer = None
    tasks = []
    app.state.tasks = tasks
    try:
        if demo:
            from demo import populate, stream
            populate(ledger)
            tasks.append(asyncio.create_task(stream(ledger)))
        else:
            producer = AIOKafkaProducer(bootstrap_servers=broker, enable_idempotence=True)
            await producer.start()
            consumer = AIOKafkaConsumer(TOPIC, bootstrap_servers=broker,
                                        group_id="edr-ledger-v1", auto_offset_reset="earliest",
                                        enable_auto_commit=False)
            await consumer.start()
            app.state.producer = producer
            tasks.append(asyncio.create_task(consume(consumer, ledger)))
            tasks.append(asyncio.create_task(dispatcher(ledger, token)))
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if consumer:
            await consumer.stop()
        if producer:
            await producer.stop()
        ledger.db.close()


app = FastAPI(title="Vigil EDR", lifespan=lifespan)


def authorize(expected, provided):
    if not expected or not secrets.compare_digest(provided.encode(), ("Bearer " + expected).encode()):
        raise HTTPException(401, "Invalid credentials")


def analyst(request: Request, authorization: str = Header("")):
    if app.state.demo and request.client and request.client.host in {"127.0.0.1", "::1"}:
        if request.url.hostname in {"127.0.0.1", "localhost", "::1"}:
            return
    authorize(app.state.analyst, authorization)


@app.get("/", include_in_schema=False)
async def dashboard():
    return FileResponse(Path(__file__).with_name("dashboard.html"))


@app.get("/health")
async def health():
    if any(task.done() for task in app.state.tasks):
        raise HTTPException(503, "Pipeline worker stopped")
    return {"mode": "demo" if app.state.demo else "kafka"}


@app.post("/api/events", status_code=202)
async def ingest(event: Process, authorization: str = Header("")):
    authorize(app.state.agents.get(event.endpoint), authorization)
    await health()
    try:
        await asyncio.wait_for(app.state.producer.send_and_wait(
            TOPIC, event.model_dump_json().encode(), key=event.endpoint.encode()), 8)
    except Exception as exc:
        raise HTTPException(503, "Kafka delivery unconfirmed. Retry with the same event ID.") from exc
    return {"accepted": event.event_id}


@app.get("/api/dashboard", dependencies=[Depends(analyst)])
async def snapshot(response: Response):
    response.headers["Cache-Control"] = "no-store"
    ledger = app.state.ledger
    return dict(**ledger.snapshot(), demo=app.state.demo, enforcing=bool(ledger.machines),
                healthy=all(not task.done() for task in app.state.tasks),
                rules=[r.summary() for r in RULES])


class Triage(BaseModel):
    status: Literal["Open", "Investigating", "Resolved"]


@app.patch("/api/alerts/{alert_id}", dependencies=[Depends(analyst)])
async def triage(alert_id: str, change: Triage):
    db = app.state.ledger.db
    with db:
        if not db.execute("UPDATE alerts SET status=? WHERE id=?", (change.status, alert_id)).rowcount:
            raise HTTPException(404, "Unknown alert")
    return change


@app.post("/api/alerts/{alert_id}/confirm-release", dependencies=[Depends(analyst)])
async def confirm_release(alert_id: str):
    """After independent verification in Defender, allow a future isolation."""
    db = app.state.ledger.db
    with db:
        result = db.execute("""UPDATE jobs SET state='Release confirmed' WHERE alert_id=?
            AND kind='Isolate' AND state IN ('Succeeded','Unconfirmed')""", (alert_id,))
        if result.rowcount != 1:
            raise HTTPException(409, "No completed or uncertain isolation on this alert")
    return {"status": "Release confirmed"}
