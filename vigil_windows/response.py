"""Persistent, evidence-bound Windows responses. No arbitrary commands or target input."""
import asyncio
import ipaddress
import json
import sqlite3
import time

from .investigations import log
from .policies import MODES, choices, registry

WAITING = ("Preparing", "Pending", "Queued")


def mode(db):
    return db.execute("SELECT value FROM configuration WHERE name='mode'").fetchone()[0]


def configure(store, actor, selected):
    if selected not in MODES:
        raise ValueError("Choose Monitor, Assisted or Automatic.")
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if selected != mode(db):
            db.execute("UPDATE policies SET response='off'")
            db.execute("UPDATE configuration SET value=? WHERE name='mode'", (selected,))
            db.execute("""UPDATE jobs SET status='Cancelled',updated=?,result='Operating mode changed'
                WHERE parent IS NULL AND status IN ('Pending','Preparing','Queued')""", (time.time(),))
            log(db, actor, "mode.change", selected)


def target_for(event, alert, operation):
    d = event["details"]
    if operation == "terminate":
        if (event["category"] != "process" or event["source"] != "Processes"
                or not event["pid"] or not d.get("started") or not d.get("path")):
            raise ValueError("A local process snapshot with a verified start time and image is required.")
        return dict(pid=event["pid"], started=d["started"], path=d["path"])
    if operation == "block":
        try:
            ip = ipaddress.ip_address(alert["context"].get("Remote", ""))
        except ValueError:
            raise ValueError("No remote IP in this alert.") from None
        if not ip.is_global or ip.is_multicast or "%" in str(ip) or ip.is_reserved:
            raise ValueError("Only single public remote IPs can be blocked.")
        return {"ip": str(ip)}
    if operation == "quarantine":
        path = d.get("destination") or d.get("path")
        if event["category"] != "file" or event["source"] != "Folders" or not path:
            raise ValueError("Select a monitored local file event.")
        return {"path": path, "observed": event["ts"]}
    if operation == "notify":
        return {"message": f"Vigil incident {alert['case_id']} · {alert['title']}"}
    if operation == "scan":
        return {"scope": "Microsoft Defender quick scan"}
    raise ValueError("Unsupported action.")


def enqueue(db, event, alert, operation, actor, manual=False):
    selected = mode(db)
    if selected == "Monitor" or operation == "off":
        if manual:
            raise ValueError("Switch to Assisted or Automatic to request actions.")
        return
    now = time.time()
    automatic = selected == "Automatic" and not manual
    status = "Queued" if automatic else "Pending"
    reason = ""
    try:
        target = target_for(event, alert, operation)
        if automatic and (now-event["ts"] > 90 or event["action"] in ("Running","Cached")
                          or event["details"].get("startup")):
            raise ValueError("Automatic actions require a fresh observation, not a startup inventory.")
        if operation == "quarantine":
            status = "Preparing"
    except ValueError as exc:
        if manual:
            raise
        status, reason, target = "Skipped", str(exc), {}
    previous = db.execute("SELECT id,status FROM jobs WHERE alert_id=? AND operation=?",
                          (alert["id"],operation)).fetchone()
    if previous:
        raise ValueError(f"Already requested as action {previous[0]} ({previous[1]}).")
    cur = db.execute("""INSERT INTO jobs(ts,updated,alert_id,case_id,rule_id,actor,mode,
        operation,target,status,result) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (now, now, alert["id"], alert["case_id"], alert["rule_id"], actor, selected,
         operation, json.dumps(target), status, reason))
    log(db, actor, "response.request", f"{cur.lastrowid} · alert {alert['id']} · {operation} · {status}")
    return cur.lastrowid


def request(store, actor, alert_id, operation):
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        record = db.execute("""SELECT e.*,a.body,l.case_id,c.status FROM alerts a
          JOIN events e ON e.id=a.event_id JOIN case_links l ON a.id=l.alert_id
          JOIN cases c ON c.id=l.case_id WHERE a.id=?""", (alert_id,)).fetchone()
        if not record or record["status"] not in ("New","Investigating"):
            raise ValueError("Choose an alert from an open incident.")
        alert = dict(json.loads(record["body"]), id=alert_id, case_id=record["case_id"])
        rule = registry(db)[0].get(alert["rule_id"])
        if not rule or operation not in choices(rule):
            raise ValueError("Action unavailable for this rule.")
        event = dict(record, details=json.loads(record["details"]))
        return enqueue(db, event, alert, operation, actor, True)


def review(store, actor, number, decision):
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM jobs WHERE id=?", (number,)).fetchone()
        if not row:
            raise ValueError("Unknown action.")
        if decision == "undo":
            if row["status"] != "Completed" or row["operation"] not in ("block", "quarantine"):
                raise ValueError("Only completed blocks and quarantines are reversible.")
            prior = db.execute("SELECT id,status FROM jobs WHERE parent=?", (number,)).fetchone()
            if prior and prior["status"] not in ("Failed","Interrupted"):
                raise ValueError("Recovery was already requested.")
            now = time.time()
            if prior:
                db.execute("""UPDATE jobs SET status='Queued',updated=?,reviewer=?,result=''
                    WHERE id=?""", (now, actor, prior["id"]))
            else:
                db.execute("""INSERT INTO jobs(ts,updated,alert_id,case_id,rule_id,actor,mode,
                    operation,target,status,result,parent,reviewer)
                    VALUES(?,?,?,?,?,?,?,?,?,'Queued','',?,?)""",
                    (now,now,row["alert_id"],row["case_id"],row["rule_id"],actor,mode(db),
                     "restore" if row["operation"]=="quarantine" else "unblock",row["target"],number,actor))
        elif decision in ("approve","reject"):
            if row["status"] != "Pending" or mode(db) == "Monitor":
                raise ValueError("Only pending requests can be reviewed.")
            db.execute("UPDATE jobs SET status=?,updated=?,reviewer=? WHERE id=?",
                       ("Queued" if decision=="approve" else "Rejected",time.time(),actor,number))
        else:
            raise ValueError("Unknown decision.")
        log(db, actor, "response."+decision, number)


def board(store, before=None):
    with store.connect() as db:
        rows = db.execute("""SELECT j.*,child.status AS recovery FROM jobs j
            LEFT JOIN jobs child ON child.parent=j.id WHERE j.id<? ORDER BY j.id DESC LIMIT 101""",
                          (before or 2**63-1,)).fetchall()
        return dict(mode=mode(db), items=[dict(r, target=json.loads(r["target"])) for r in rows[:100]],
                    more=len(rows)>100)


class Worker:
    def __init__(self, store, adapter):
        self.store, self.adapter = store, adapter
        self.stop = False

    def recover(self):
        with self.store.connect() as db:
            # Never repeat an operation after a crash, even if completion was not recorded.
            rows = db.execute("""UPDATE jobs SET status='Interrupted',updated=?,result='Restarted. Verify the endpoint.'
                WHERE status IN ('Running','Queued','Preparing') RETURNING id""",(time.time(),)).fetchall()
            for row in rows:
                log(db, "Vigil", "response.interrupted", row[0])

    def tick(self):
        with self.store.connect() as db:
            if not db.execute("SELECT 1 FROM jobs WHERE status IN ('Queued','Preparing') LIMIT 1").fetchone():
                return False
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM jobs WHERE status IN ('Queued','Preparing') ORDER BY id LIMIT 1").fetchone()
            if not row:
                return False
            job = dict(row)
            number, operation = job["id"], job["operation"]
            target = json.loads(job["target"])
            now = time.time()
            automatic = job["mode"] == "Automatic" and job["actor"] == "@rule"
            reason = ""
            if not job["parent"]:
                live = db.execute("""SELECT c.status FROM cases c JOIN case_links l ON c.id=l.case_id
                    WHERE l.alert_id=?""", (job["alert_id"],)).fetchone()
                if not live or live[0] not in ("New", "Investigating") or mode(db) != job["mode"]:
                    reason = "Incident expired or policy changed."
                elif now-job["ts"] > (90 if automatic else 3600):
                    reason = "Action expired. Review fresh evidence."
                elif automatic:
                    interval = {"scan":3600, "notify":10}.get(operation, 60)
                    if db.execute("""SELECT 1 FROM jobs WHERE id<>? AND operation=? AND updated>?
                        AND status IN ('Completed','Failed','Running')""", (number,operation,now-interval)).fetchone():
                        reason = "Automatic action rate limit."
                elif job["status"] != "Preparing" and not job["reviewer"]:
                    reason = "Approval missing."
            if reason:
                db.execute("UPDATE jobs SET status='Skipped',updated=?,result=? WHERE id=?", (now,reason,number))
                log(db, "Vigil", "response.skipped", f"{number} · {reason}")
                return True
            if job["status"] != "Preparing":
                db.execute("UPDATE jobs SET status='Running',updated=? WHERE id=?", (now,number))
                log(db, "Vigil", "response.start", number)
        try:
            if job["status"] == "Preparing":
                target.update(self.adapter.fingerprint(target))
                status, result = ("Queued" if automatic else "Pending"), "File identity recorded"
            else:
                result = self.adapter.execute(operation, target, job["parent"] or number)
                status = "Completed"
        except Exception as exc:
            result = str(exc)[:240] if isinstance(exc, ValueError) else f"Windows action failed ({type(exc).__name__}). Check access and sensor health."
            status = "Failed"
        with self.store.connect() as db:
            updated = db.execute("""UPDATE jobs SET status=?,updated=?,target=?,result=?
                WHERE id=? AND status IN ('Running','Preparing')""",
                (status,time.time(),json.dumps(target),result,number))
            if updated.rowcount:
                log(db,"Vigil","response."+status.lower(),f"{number} · {operation} · {result}")
        return True

    async def run(self, notify):
        while not self.stop:
            try:
                if await asyncio.to_thread(self.tick):
                    notify({"type":"response"})
                    continue
            except sqlite3.Error:
                await asyncio.sleep(1)
            await asyncio.sleep(.6)
