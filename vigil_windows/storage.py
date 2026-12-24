"""WAL storage shared by a single collector and authenticated API clients."""
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .engine import ALLOW_FIELDS, SCHEMA, evaluate
from .analytics import LEVELS, MIGRATION, rate_event
from . import investigations, policies, response, behavior


MIGRATIONS = (
    """
    CREATE TABLE users(
      name TEXT PRIMARY KEY, password TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','analyst')), disabled INTEGER DEFAULT 0
    );
    CREATE TABLE sessions(
      digest TEXT PRIMARY KEY, name TEXT REFERENCES users(name), expires INTEGER NOT NULL
    );
    CREATE INDEX sessions_expiry ON sessions(expires);
    CREATE TABLE audit(
      id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, target TEXT NOT NULL
    );
    CREATE TABLE settings(
      id INTEGER PRIMARY KEY CHECK(id=1), days INTEGER NOT NULL CHECK(days BETWEEN 1 AND 365)
    );
    INSERT INTO settings VALUES(1, 14);
    """,
    """
    CREATE TABLE events(
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
      source TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL,
      pid INTEGER, details TEXT NOT NULL
    );
    CREATE INDEX event_age ON events(ts);
    CREATE INDEX event_kind ON events(category, id);
    CREATE INDEX event_process ON events(pid, id);
    CREATE INDEX event_source ON events(source, id);
    CREATE INDEX audit_age ON audit(ts);
    """,
    SCHEMA,
    MIGRATION,
    investigations.SCHEMA,
    behavior.SCHEMA,
)


def audit(db, actor, action, target=""):
    db.execute("INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)",
               (time.time(), actor, action, target))


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > len(MIGRATIONS):
                raise RuntimeError("This database needs a newer version of Vigil.")
            for index in range(version, len(MIGRATIONS)):
                db.executescript("BEGIN IMMEDIATE;\n" + MIGRATIONS[index])
                if index == 4:
                    investigations.backfill(db)
                db.execute(f"PRAGMA user_version={index + 1}")
                db.commit()

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            with db:
                yield db
        finally:
            db.close()

    def save(self, batch):
        return self.save_batch(batch)[0]

    def save_batch(self, batch):
        committed = []
        alerts = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            exceptions = {}
            index, assignments = policies.active(db)
            for rule_id, field, value in db.execute("SELECT rule_id,field,value FROM exceptions"):
                exceptions.setdefault(rule_id, []).append((field, value))
            for event in batch:
                cursor = db.execute("""
                    INSERT INTO events(ts,source,category,action,pid,details)
                    VALUES(?,?,?,?,?,?)""",
                    (event["ts"], event["source"], event["category"], event["action"],
                     event["pid"], json.dumps(event["details"], separators=(",", ":"))))
                record = dict(event, id=cursor.lastrowid)
                committed.append(record)
                matches = evaluate(db, record, exceptions, index)
                for alert in matches:
                    investigations.attach(db, record, alert)
                    action = assignments.get(alert["rule_id"], "off")
                    if action != "off":
                        response.enqueue(db, record, alert, action, "@rule")
                details = record["details"]
                if record["category"] in ("process", "image") and details.get("sha256") and details.get("path"):
                    db.execute("INSERT OR REPLACE INTO observed_hashes VALUES(?,?,?,?)",
                               (details["sha256"].lower(), record["ts"], details["path"], details.get("signature")))
                rate_event(db, record, matches)
                alerts.extend(matches)
        return committed, alerts

    def alerts(self, limit=100, before=None, severity=None, start=None):
        conditions = ["id < ?"]
        params = [before if before is not None else 2**63-1]
        if severity:
            conditions.append("json_extract(body,'$.severity')=?")
            params.append(severity)
        if start is not None:
            conditions.append("ts >= ?")
            params.append(start)
        with self.connect() as db:
            rows = db.execute("SELECT id,ts,body,case_id FROM alerts JOIN case_links ON id=alert_id WHERE " + " AND ".join(conditions) +
                              " ORDER BY id DESC LIMIT ?", [*params, limit])
            return [dict(json.loads(row["body"]), id=row["id"], ts=row["ts"], case_id=row["case_id"]) for row in rows]

    def evidence(self, alert_id):
        with self.connect() as db:
            alert = db.execute("SELECT body FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not alert:
                return None
            ids = json.loads(alert[0])["evidence"]
            rows = db.execute("""SELECT * FROM events WHERE id IN (SELECT value FROM json_each(?))
                                 ORDER BY ts,id""", (json.dumps(ids),))
            return [dict(row, details=json.loads(row["details"])) for row in rows]

    def allowlist(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM exceptions ORDER BY id")]

    def allow(self, actor, rule, field, value, reason):
        if field not in ALLOW_FIELDS or not value.strip() or not reason.strip():
            raise ValueError("Choose a rule, field, exact value and reason.")
        with self.connect() as db:
            if rule not in policies.registry(db)[0]:
                raise ValueError("Unknown rule.")
            result = db.execute("""INSERT OR IGNORE INTO exceptions(rule_id,field,value,reason,actor)
                                   VALUES(?,?,?,?,?)""", (rule, field, value.casefold(), reason, actor))
            if not result.rowcount:
                raise ValueError("This exception already exists.")
            db.execute("DELETE FROM hits WHERE rule_id=?", (rule,))
            audit(db, actor, "allowlist.add", f"{rule} {field}={value} ({reason})")
            return result.lastrowid

    def remove_exception(self, actor, number):
        with self.connect() as db:
            row = db.execute("DELETE FROM exceptions WHERE id=? RETURNING rule_id,field,value",
                             (number,)).fetchone()
            if not row:
                return False
            db.execute("DELETE FROM hits WHERE rule_id=?", (row[0],))
            audit(db, actor, "allowlist.remove", f"{row[0]} {row[1]}={row[2]}")
            return True

    def history(self, limit=100, before=None, after=None, category=None, pid=None,
                source=None, start=None, end=None, severity=None):
        conditions, params = [], []
        if category == "changes":
            conditions.append("category IN ('file','registry')")
            category = None
        if severity is not None:
            conditions.append("COALESCE(rank,0)=?" if severity == "info" else "rank=?")
            params.append(LEVELS.index(severity))
        for clause, value in (("id < ?", before), ("id > ?", after), ("category = ?", category),
                              ("pid = ?", pid), ("source = ?", source), ("ts >= ?", start),
                              ("ts <= ?", end)):
            if value is not None:
                conditions.append(clause)
                params.append(value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        order = "ASC" if after is not None else "DESC"
        with self.connect() as db:
            rows = db.execute(f"""SELECT events.*, COALESCE(rank,0) AS severity
                               FROM events LEFT JOIN event_levels ON events.id=event_levels.event_id
                               {where} ORDER BY id {order} LIMIT ?""",
                              [*params, limit])
            return [dict(row, details=json.loads(row["details"]), severity=LEVELS[row["severity"]])
                    for row in rows]

    def retention(self):
        with self.connect() as db:
            return db.execute("SELECT days FROM settings").fetchone()[0]

    def set_retention(self, actor, days):
        with self.connect() as db:
            db.execute("UPDATE settings SET days=?", (days,))
            audit(db, actor, "retention.changed", str(days))

    def clean(self):
        now = time.time()
        cutoff = now - self.retention() * 86400
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            db.execute("DELETE FROM behavior WHERE start < ?", (cutoff,))
            db.execute("DELETE FROM hits WHERE ts < ?", (now - 3600,))
            db.execute("DELETE FROM observed_hashes WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM intelligence WHERE ts < ?", (cutoff,))
            for table in ("events", "audit"):
                while True:
                    result = db.execute(f"DELETE FROM {table} WHERE id IN "
                                        f"(SELECT id FROM {table} WHERE ts < ? LIMIT 2000)", (cutoff,))
                    db.commit()
                    if result.rowcount < 2000:
                        break
            db.execute("DELETE FROM cases WHERE NOT EXISTS (SELECT 1 FROM case_links WHERE case_id=cases.id)")
            db.execute("""DELETE FROM jobs WHERE updated<? AND parent IS NULL
                AND operation NOT IN ('block','quarantine')""", (cutoff,))

    def actions(self, limit):
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]

    def log(self, actor, action, target=""):
        with self.connect() as db:
            audit(db, actor, action, target)
