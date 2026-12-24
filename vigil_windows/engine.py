"""Sigma-style selections with bounded, transaction-local correlation."""
import ipaddress
import json
import ntpath
import re
from collections import defaultdict
from pathlib import Path

import yaml

FIELDS = {
    "Source", "Action", "EventID", "Name", "Image", "Parent", "Command", "Path",
    "Directory", "Key", "Account", "Origin", "LogonId", "LogonType", "GroupSID",
    "Remote", "Port", "State", "Public", "Query", "Instance"
}
ALLOW_FIELDS = {"Image", "Parent", "Path", "Directory", "Account", "Remote", "Key", "Name"}
SCHEMA = """
CREATE TABLE alerts(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, rule_id TEXT NOT NULL,
 subject TEXT NOT NULL, event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
 body TEXT NOT NULL, UNIQUE(rule_id,event_id)
);
CREATE INDEX alerts_lookup ON alerts(rule_id,subject,ts);
CREATE TABLE hits(
 rule_id TEXT NOT NULL, subject TEXT NOT NULL, ts REAL NOT NULL,
 event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE, item TEXT NOT NULL
);
CREATE INDEX hit_window ON hits(rule_id,subject,ts);
CREATE INDEX hit_age ON hits(ts);
CREATE INDEX hit_event ON hits(event_id);
CREATE INDEX alert_event ON alerts(event_id);
CREATE TABLE exceptions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, field TEXT NOT NULL,
 value TEXT NOT NULL, reason TEXT NOT NULL, actor TEXT NOT NULL,
 UNIQUE(rule_id,field,value)
);
"""


def normalize(event):
    d = event["details"]
    category = event["category"]
    image = d.get("Image") or d.get("NewProcessName")
    if category == "process" and not image:
        image = d.get("path")
    fields = {
        "Source": event["source"], "Action": event["action"], "EventID": str(d.get("event_id", "")),
        "Image": image, "Name": d.get("name") or ntpath.basename(image or ""),
        "Parent": ntpath.basename(d.get("parent") or d.get("ParentImage") or d.get("ParentProcessName") or ""),
        "Command": d.get("command") or d.get("CommandLine") or "",
    }
    if category == "file":
        path = d.get("destination") or d.get("TargetFilename") or d.get("path") or ""
        fields.update(Path=path, Directory=ntpath.dirname(path))
    elif category == "registry":
        target = d.get("TargetObject") or ntpath.join(d.get("key", ""), d.get("value", ""))
        fields["Key"] = target
    elif category == "auth":
        domain = d.get("TargetDomainName", "")
        name = d.get("TargetUserName", "")
        fields.update(Account=(domain + "\\" + name if domain else name) if name and name != "-" else "",
                      Origin=next((d[k] for k in ("IpAddress", "WorkstationName")
                                   if d.get(k) not in ("-", "", None)), "local"),
                      LogonType=d.get("LogonType"), GroupSID=d.get("TargetSid"),
                      LogonId=d.get("TargetLogonId") or d.get("SubjectLogonId"))
        if fields["LogonId"] in ("0x0", "-", "0"):
            fields["LogonId"] = ""
    elif category in ("dns", "network"):
        if d.get("ProcessGuid"):
            fields["Instance"] = d["ProcessGuid"]
        elif event.get("pid") and d.get("started"):
            fields["Instance"] = f"{event['pid']}@{d['started']}"
        fields["Query"] = d.get("QueryName")
        addr, _, port = (d.get("remote") or "").rpartition(":")
        addr = d.get("DestinationIp") or addr.strip("[]")
        if addr:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                return {}
            state = d.get("state")
            if event["source"] == "Sysmon" and str(d.get("Initiated")).lower() == "true":
                state = "ESTABLISHED" if d.get("Protocol", "").lower() == "tcp" else "UDP"
            fields.update(Remote=str(ip), Port=d.get("DestinationPort") or port, State=state,
                          Public="yes" if ip.is_global and not ip.is_multicast else "no")
    return {field: str(value).casefold() for field, value in fields.items() if value}


def selection(spec):
    if not isinstance(spec, dict) or not spec:
        raise ValueError("A selection requires at least one field")
    predicates = []
    operators = {"": str.__eq__, "contains": str.__contains__, "endswith": str.endswith,
                 "startswith": str.startswith}
    for key, raw in spec.items():
        parts = key.split("|")
        field = parts.pop(0)
        combine = all if parts and parts[-1] == "all" else any
        if combine is all:
            parts.pop()
        modifier = "|".join(parts)
        values = raw if isinstance(raw, list) else [raw]
        if field not in FIELDS or modifier not in operators or not values or any(
                not isinstance(v, str) or not v or "*" in v or "?" in v for v in values):
            raise ValueError(f"Invalid field, operation or literal: {key}")
        predicates.append((field, operators[modifier], combine, [v.casefold() for v in values]))

    def matches(fields):
        for field, operation, combine, values in predicates:
            if field not in fields or not combine(operation(fields[field], v) for v in values):
                return False
        return True

    return matches


class Rule:
    def __init__(self, spec):
        self.id = spec["id"]
        self.source = yaml.safe_dump(spec, sort_keys=False, allow_unicode=True)
        source = spec["logsource"]
        self.category = source["category"]
        if source["product"] != "windows" or self.category not in {
                "process", "registry", "file", "network", "dns", "auth"}:
            raise ValueError("Unsupported event source")
        tactic, technique = spec["tags"]
        if (not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", technique)
                or not re.fullmatch(r"attack\.[a-z_]+", tactic)
                or not re.fullmatch("[a-z0-9-]+", self.id)
                or spec["level"] not in {"low", "medium", "high", "critical"}):
            raise ValueError(f"Invalid rule metadata: {self.id}")
        self.meta = dict(rule_id=self.id, title=spec["title"], severity=spec["level"],
                         category=self.category, tactic=tactic[7:].replace("_", " ").title(),
                         technique=technique[7:].upper())
        detection = spec["detection"]
        if set(detection) != {"selection", "condition"} or detection["condition"] != "selection":
            raise ValueError("Expected condition: selection")
        self.matches = selection(detection["selection"])
        self.window = spec.get("correlation")
        self.finish = None
        if self.window is not None:
            w = self.window
            if (set(w) - {"group", "distinct", "then", "count", "seconds"}
                    or not w["group"] or not set(w["group"]) <= FIELDS
                    or not 1 <= w["seconds"] <= 3600 or not 1 <= w["count"] <= 100
                    or ("distinct" in w and w["distinct"] not in FIELDS)):
                raise ValueError(f"Invalid correlation: {self.id}")
            if "then" in w:
                self.finish = selection(w["then"])
            self.meta["correlation"] = w

    def correlate(self, db, event, fields, first):
        w = self.window
        if not all(fields.get(k) for k in w["group"]):
            return None
        subject = json.dumps([fields[k] for k in w["group"]])
        now = event["ts"]
        key = (self.id, subject, now - w["seconds"], now)
        if first:
            item = fields.get(w["distinct"]) if "distinct" in w else str(event["id"])
            if not item:
                return None
            db.execute("INSERT INTO hits VALUES(?,?,?,?,?)",
                       (self.id, subject, now, event["id"], item))
            if self.finish:
                return None
        if db.execute("""SELECT 1 FROM alerts WHERE rule_id=? AND subject=?
                         AND ts BETWEEN ? AND ? LIMIT 1""", key).fetchone():
            return None
        rows = db.execute("""SELECT MAX(event_id) FROM hits
              WHERE rule_id=? AND subject=? AND ts BETWEEN ? AND ?
              GROUP BY item ORDER BY MAX(event_id) DESC LIMIT ?""", (*key, w["count"]))
        evidence = [row[0] for row in rows]
        if len(evidence) < w["count"]:
            return None
        if self.finish:
            evidence.insert(0, event["id"])
        return subject, evidence[::-1]


RULES = {}
BY_CATEGORY = defaultdict(list)
for document in yaml.safe_load_all(Path(__file__).with_name("rules.yml").read_text(encoding="utf8")):
    rule = Rule(document)
    if rule.id in RULES:
        raise ValueError(f"Repeated rule ID: {rule.id}")
    RULES[rule.id] = rule
    BY_CATEGORY[rule.category].append(rule)


def evaluate(db, event, exceptions, index=BY_CATEGORY):
    category = event["category"]
    if category not in index or event["action"] in {"Exited", "Closed", "Deleted", "Removed"}:
        return []
    fields = normalize(event)
    alerts = []
    for rule in index[category]:
        first = rule.matches(fields)
        if not first and not (rule.finish and rule.finish(fields)):
            continue
        if any(fields.get(k) == v for k, v in exceptions.get(rule.id, ())):
            continue
        subject = ""
        evidence = [event["id"]]
        if rule.window:
            result = rule.correlate(db, event, fields, first)
            if not result:
                continue
            subject, evidence = result
        elif category == "process" and event.get("pid"):
            # Snapshots, WMI and event subscriptions may report the same launch.
            subject = json.dumps([event["pid"], fields.get("Name")])
            if db.execute("""SELECT 1 FROM alerts WHERE rule_id=? AND subject=?
                            AND ts BETWEEN ? AND ? LIMIT 1""",
                          (rule.id, subject, event["ts"] - 3, event["ts"])).fetchone():
                continue
        body = dict(rule.meta, evidence=evidence, source=event["source"], pid=event["pid"],
                    context={k: fields[k] for k in sorted(ALLOW_FIELDS) if k in fields})
        cursor = db.execute("INSERT INTO alerts(ts,rule_id,subject,event_id,body) VALUES(?,?,?,?,?)",
                            (event["ts"], rule.id, subject, event["id"], json.dumps(body)))
        alerts.append(dict(body, id=cursor.lastrowid, ts=event["ts"]))
    return alerts
