"""Durable notification outbox and opt-in Defender for Endpoint actions."""
import asyncio
import json
import re
import time

import httpx
from detection import Process

BASE = "https://api.security.microsoft.com/api"


async def deliver(ledger, client, job, token):
    db = ledger.db
    remote = job["remote"]
    attempts = job["attempts"] + 1
    delay = min(120, 2 ** min(attempts, 7))
    notify = job["kind"] == "Notify"
    # An interrupted isolation POST has an unknown outcome. Never blindly repeat it.
    if not notify and not remote:
        source = db.execute("""SELECT e.body FROM events e JOIN alerts a ON a.event_id=e.id
                                WHERE a.id=?""", (job["alert_id"],)).fetchone()
        event = Process.model_validate_json(source["body"])
        stale = abs(time.time() - event.timestamp.timestamp()) > 300
        if stale or not token or ledger.machines.get(event.endpoint) != job["target"]:
            with db:
                db.execute("UPDATE jobs SET state=? WHERE id=?",
                           ("Stale" if stale else "Disabled", job["id"]))
            return
        with db:
            db.execute("UPDATE jobs SET state='Submitting' WHERE id=?", (job["id"],))
    try:
        if notify:
            row = db.execute("""SELECT a.details,e.endpoint,e.received FROM alerts a
                JOIN events e ON e.id=a.event_id WHERE a.id=?""", (job["alert_id"],)).fetchone()
            payload = dict(alert_id=job["alert_id"], endpoint=row["endpoint"],
                           received=row["received"], **json.loads(row["details"]))
            result = await client.post(ledger.webhook, json=payload,
                                       headers={"Idempotency-Key": job["id"]})
            result.raise_for_status()
            state = "Delivered"
        else:
            headers = {"Authorization": "Bearer " + token}
            if remote:
                result = await client.get(f"{BASE}/machineactions/{remote}", headers=headers)
            else:
                result = await client.post(f"{BASE}/machines/{job['target']}/isolate",
                                           headers=headers, json={"IsolationType": "Full",
                                           "Comment": "Critical EDR alert " + job["alert_id"]})
            result.raise_for_status()
            data = result.json()
            if not isinstance(data, dict) or not re.fullmatch("[a-zA-Z0-9-]+", str(data.get("id", ""))):
                raise ValueError("Invalid machine action")
            remote = str(data["id"])
            state = data.get("status")
            if state not in ("Succeeded", "Failed", "Cancelled", "TimeOut"):
                state = "Pending" if attempts < 120 else "Unconfirmed"
            delay = 15
    except (httpx.HTTPError, ValueError, TypeError):
        if notify:
            state = "Queued" if attempts < 6 else "Failed"
        else:
            state = "Pending" if remote and attempts < 120 else "Unconfirmed"
    with db:
        db.execute("UPDATE jobs SET state=?, remote=?, attempts=?, due=? WHERE id=?",
                   (state, remote, attempts, time.time() + delay, job["id"]))


async def dispatcher(ledger, token):
    async with httpx.AsyncClient(timeout=8, trust_env=False) as client:
        while True:
            job = ledger.db.execute("""SELECT * FROM jobs WHERE state IN ('Queued','Pending')
                AND due<=? ORDER BY due,rowid LIMIT 1""", (time.time(),)).fetchone()
            if job:
                await deliver(ledger, client, job, token)
            else:
                await asyncio.sleep(0.4)
