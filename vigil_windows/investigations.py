"""Incident grouping, evidence and the investigation journal."""
import json
import time

from .analytics import LEVELS

SCHEMA = """
CREATE TABLE policies (
 rule_id TEXT PRIMARY KEY, source TEXT, enabled INTEGER NOT NULL, response TEXT NOT NULL DEFAULT 'off'
);
CREATE TABLE cases (
 id INTEGER PRIMARY KEY AUTOINCREMENT, cluster TEXT NOT NULL, opened REAL NOT NULL,
 updated REAL NOT NULL, status TEXT NOT NULL DEFAULT 'New', revision INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX incident_cluster ON cases(cluster,updated);
CREATE TABLE case_links (
 alert_id INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
 case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE
);
CREATE INDEX case_lookup ON case_links(case_id,alert_id);
CREATE TABLE journal (
 id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
 ts REAL NOT NULL, actor TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE configuration (name TEXT PRIMARY KEY, value BLOB NOT NULL);
INSERT INTO configuration VALUES('mode','Monitor');
CREATE TABLE jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, updated REAL NOT NULL,
 alert_id INTEGER NOT NULL, case_id INTEGER NOT NULL, rule_id TEXT NOT NULL,
 actor TEXT NOT NULL, mode TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL,
 status TEXT NOT NULL, result TEXT NOT NULL, reviewer TEXT, parent INTEGER UNIQUE,
 UNIQUE(alert_id,operation)
);
CREATE INDEX jobs_state ON jobs(status,id);
CREATE TABLE intelligence (
 indicator TEXT NOT NULL, provider TEXT NOT NULL, ts REAL NOT NULL, result TEXT NOT NULL,
 PRIMARY KEY(indicator,provider)
);
CREATE INDEX intel_time ON intelligence(ts);
CREATE TABLE observed_hashes (
 digest TEXT PRIMARY KEY, ts REAL NOT NULL, path TEXT NOT NULL, signature TEXT
);
"""
TRANSITIONS = {
    "New": ("Investigating",),
    "Investigating": ("Resolved", "False Positive"),
    "Resolved": ("Investigating",),
    "False Positive": ("Investigating",),
}


def log(db, actor, action, target):
    db.execute("INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)",
               (time.time(), actor, action, str(target)))


def cluster(event, alert):
    d = event["details"]
    ctx = alert["context"]
    if event["pid"] and d.get("started"):
        return f"Process {event['pid']} @ {d['started']}"
    if d.get("ProcessGuid"):
        return "Process " + d["ProcessGuid"]
    for key in ("Account", "Directory", "Remote", "Key", "Image"):
        if ctx.get(key):
            return key + " " + ctx[key]
    return f"{alert['rule_id']} · PID {event['pid']}"


def attach(db, event, alert):
    group = cluster(event, alert)
    ts = alert["ts"]
    row = db.execute("""SELECT id FROM cases WHERE cluster=? AND updated BETWEEN ? AND ?
        AND status IN ('New','Investigating') ORDER BY updated DESC,id DESC LIMIT 1""",
                     (group, ts - 900, ts)).fetchone()
    if row:
        number = row[0]
        db.execute("UPDATE cases SET updated=?,revision=revision+1 WHERE id=?", (ts, number))
    else:
        number = db.execute("INSERT INTO cases(cluster,opened,updated) VALUES(?,?,?)",
                            (group, ts, ts)).lastrowid
    db.execute("INSERT INTO case_links VALUES(?,?)", (alert["id"], number))
    alert["case_id"] = number
    return number


def backfill(db):
    for row in db.execute("""SELECT a.*, e.pid,e.details FROM alerts a
                            JOIN events e ON a.event_id=e.id ORDER BY a.ts,a.id"""):
        event = dict(pid=row["pid"], details=json.loads(row["details"]))
        attach(db, event, dict(json.loads(row["body"]), id=row["id"], ts=row["ts"]))
    db.execute("""INSERT OR REPLACE INTO observed_hashes
        SELECT lower(json_extract(details,'$.sha256')), ts, json_extract(details,'$.path'),
        json_extract(details,'$.signature') FROM events WHERE category IN ('process','image')
        AND json_extract(details,'$.sha256') IS NOT NULL AND json_extract(details,'$.path') IS NOT NULL
        ORDER BY ts""")


def list_cases(store, status=None, before=None):
    with store.connect() as db:
        rows = db.execute("""SELECT c.*,count(*) AS total,
          MAX(CASE json_extract(a.body,'$.severity') WHEN 'critical' THEN 4 WHEN 'high' THEN 3
          WHEN 'medium' THEN 2 ELSE 1 END) AS rank, group_concat(DISTINCT a.rule_id) AS rules
          FROM cases c JOIN case_links l ON l.case_id=c.id JOIN alerts a ON l.alert_id=a.id
          WHERE (? IS NULL OR c.status=?) AND c.id<? GROUP BY c.id ORDER BY c.id DESC LIMIT 101""",
                          (status, status, before or 2**63-1))
        items = [dict(r, severity=LEVELS[r["rank"]]) for r in rows]
        return {"items": items[:100], "more": len(items) > 100}


def update_case(store, number, actor, revision, status, note):
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM cases WHERE id=?", (number,)).fetchone()
        if not row or row["revision"] != revision:
            raise ValueError("Incident changed or expired. Reopen it before saving.")
        if status != row["status"] and status not in TRANSITIONS[row["status"]]:
            raise ValueError("Start investigating before closing an incident.")
        if not note.strip() and (status == row["status"] or status in ("Resolved", "False Positive")):
            raise ValueError("Enter an investigation note or a reason for closing.")
        db.execute("UPDATE cases SET status=?,revision=revision+1 WHERE id=?", (status, number))
        db.execute("INSERT INTO journal(case_id,ts,actor,status,note) VALUES(?,?,?,?,?)",
                   (number, time.time(), actor, status, note.strip()))
        if status in ("Resolved", "False Positive"):
            db.execute("""UPDATE jobs SET status='Cancelled',updated=?,result='Incident closed'
                WHERE case_id=? AND parent IS NULL AND status IN ('Pending','Queued','Preparing')""", (time.time(), number))
        log(db, actor, "case.update", f"{number} · {status}")


def incident(store, number):
    with store.connect() as db:
        db.execute("BEGIN")
        row = db.execute("SELECT * FROM cases WHERE id=?", (number,)).fetchone()
        if not row:
            raise ValueError("This incident is no longer available.")
        alerts = [dict(json.loads(a["body"]), id=a["id"], ts=a["ts"], case_id=number)
                  for a in db.execute("""SELECT a.* FROM alerts a JOIN case_links l ON a.id=l.alert_id
                     WHERE l.case_id=? ORDER BY a.ts,a.id""", (number,))]
        ids = sorted({i for a in alerts for i in a["evidence"]})
        events = [dict(r, details=json.loads(r["details"])) for r in db.execute("""
            SELECT * FROM events WHERE id IN (SELECT value FROM json_each(?)) ORDER BY ts,id""",
            (json.dumps(ids),))]
        # Add local context only for a verified PID generation. A numeric PID alone can be reused.
        context = {}
        if row["cluster"].startswith("Process ") and events:
            instances = {(e["pid"], e["details"]["started"]) for e in events
                         if e["pid"] and e["details"].get("started")}
            evidence = set(ids)
            for pid, started in instances:
                for item in db.execute("""SELECT * FROM events WHERE pid=? AND ts BETWEEN ? AND ?
                        AND json_extract(details,'$.started')=? ORDER BY ts,id""",
                        (pid, events[0]["ts"]-60, events[-1]["ts"]+60, started)):
                    if item["id"] not in evidence:
                        context[item["id"]] = dict(item, details=json.loads(item["details"]))
        journal = [dict(r) for r in db.execute(
            "SELECT * FROM journal WHERE case_id=? ORDER BY ts,id", (number,))]
        actions = [dict(r) for r in db.execute(
            "SELECT * FROM jobs WHERE case_id=? ORDER BY id", (number,))]
        timeline = [dict(kind=k, **item) for k,items in
                    (("Event", events), ("Context", context.values()), ("Alert", alerts),
                     ("Review", journal), ("Response", actions))
                    for item in items]
        for item in actions:
            if item["updated"] != item["ts"]:
                timeline.append(dict(kind="Outcome", **dict(item, ts=item["updated"])))
        timeline.sort(key=lambda x: x["ts"])
        return dict(row, alerts=alerts, timeline=timeline, missing=sorted(set(ids)-{e["id"] for e in events}),
                    transitions=TRANSITIONS[row["status"]])
