"""Single-worker SQLite ledger. Commit source event, detections and jobs together."""
import json
import sqlite3
import time
from uuid import uuid4

from detection import RULES


class Ledger:
    def __init__(self, path, machines, webhook, exceptions=()):
        self.exceptions = set()
        known = {rule.id for rule in RULES}
        for entry in exceptions:
            if (not isinstance(entry, dict) or set(entry) != {"rule_id", "endpoint", "Image"}
                    or not all(isinstance(v, str) and v.strip() for v in entry.values())
                    or entry["rule_id"] not in known):
                raise ValueError("Expected a known Linux rule_id, endpoint and exact Image")
            self.exceptions.add((entry["rule_id"], entry["endpoint"], entry["Image"]))
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.machines = machines
        self.webhook = webhook
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY, endpoint TEXT, received INTEGER, body TEXT);
            CREATE INDEX IF NOT EXISTS by_time ON events(received);
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY, event_id TEXT, details TEXT, status TEXT DEFAULT 'Open');
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, alert_id TEXT, kind TEXT, target TEXT,
                state TEXT, due REAL, attempts INTEGER DEFAULT 0, remote TEXT);
            CREATE INDEX IF NOT EXISTS pending ON jobs(state, due);
            CREATE INDEX IF NOT EXISTS by_alert ON jobs(alert_id);
            CREATE TABLE IF NOT EXISTS rejected (
                partition INTEGER, offset INTEGER, PRIMARY KEY(partition,offset));
            UPDATE jobs SET state='Unconfirmed' WHERE state='Submitting';
        """)

    def enqueue(self, alert_id, kind, target, state="Queued"):
        self.db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,0,0,NULL)",
                        (str(uuid4()), alert_id, kind, target, state))

    def record(self, event, received=None):
        now = int(time.time()) if received is None else received
        with self.db:
            identity = f"{event.endpoint}/{event.event_id}"
            inserted = self.db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?)",
                                       (identity, event.endpoint, now, event.model_dump_json()))
            if not inserted.rowcount:
                return
            for rule in RULES:
                if (rule.id, event.endpoint, event.Image) in self.exceptions or not rule.matches(event):
                    continue
                alert_id = str(uuid4())
                self.db.execute("INSERT INTO alerts(id,event_id,details) VALUES(?,?,?)",
                                (alert_id, identity, json.dumps(rule.summary())))
                if self.webhook:
                    self.enqueue(alert_id, "Notify", "")
                if rule.level == "critical":
                    machine = self.machines.get(event.endpoint)
                    if not machine:
                        self.enqueue(alert_id, "Isolate", "", "Simulated")
                    elif abs(time.time() - event.timestamp.timestamp()) > 300:
                        self.enqueue(alert_id, "Isolate", machine, "Stale")
                    else:
                        active = self.db.execute("""
                            SELECT 1 FROM jobs WHERE target=? AND kind='Isolate'
                            AND state IN ('Queued','Submitting','Pending','Unconfirmed','Succeeded')
                        """, (machine,)).fetchone()
                        self.enqueue(alert_id, "Isolate", machine, "Duplicate" if active else "Queued")

    def alert(self, row):
        jobs = self.db.execute("SELECT kind,state,remote FROM jobs WHERE alert_id=?", (row["id"],))
        return dict(id=row["id"], status=row["status"], received=row["received"],
                    event=json.loads(row["body"]), actions=[dict(j) for j in jobs],
                    **json.loads(row["details"]))

    def snapshot(self):
        minute = int(time.time()) // 60
        start = (minute - 59) * 60
        series = [0] * 60
        for bucket, count in self.db.execute(
                "SELECT received/60, count(*) FROM events WHERE received>=? GROUP BY 1", (start,)):
            if bucket <= minute:
                series[bucket - minute + 59] = count
        alerts = self.db.execute("""
            SELECT a.*,e.body,e.received FROM alerts a JOIN events e ON a.event_id=e.id
            ORDER BY a.rowid DESC LIMIT 200""")
        hosts = self.db.execute("""SELECT endpoint, max(received) AS seen, count(*) AS volume
            FROM events WHERE received>=? GROUP BY endpoint ORDER BY seen DESC""", (start,))
        recent = self.db.execute("SELECT body FROM events ORDER BY rowid DESC LIMIT 100")
        return dict(series=series, minute=minute, alerts=[self.alert(a) for a in alerts],
                    endpoints=[dict(h) for h in hosts],
                    events=[json.loads(e[0]) for e in recent],
                    rejected=self.db.execute("SELECT count(*) FROM rejected").fetchone()[0])
