"""Windowed SOC read models. All counts derive from committed local observations."""
import csv
import ipaddress
import json
import time
from functools import lru_cache

LEVELS = ("info", "low", "medium", "high", "critical")
WEIGHTS = (0, 5, 25, 55, 85)
MIGRATION = """
CREATE INDEX alerts_time ON alerts(ts);
CREATE TABLE event_levels (
    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    rank INTEGER NOT NULL CHECK(rank BETWEEN 1 AND 4)
);
CREATE INDEX levels_lookup ON event_levels(rank, event_id);
INSERT INTO event_levels
SELECT event_id, MAX(CASE json_extract(body,'$.severity')
    WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END)
    FROM alerts GROUP BY event_id;
INSERT OR REPLACE INTO event_levels
SELECT id, 4 FROM events WHERE source='Defender' AND json_extract(details,'$.event_id') IN (1006,1116);
"""


def rate_event(db, row, detections):
    rank = max((LEVELS.index(a["severity"]) for a in detections), default=0)
    if row["source"] == "Defender" and row["details"].get("event_id") in (1006, 1116):
        rank = 4
    if rank:
        db.execute("INSERT INTO event_levels VALUES(?,?)", (row["id"], rank))
    row["severity"] = LEVELS[rank]


def overview(store, span=60, now=None):
    """Use sixty closed buckets so a partial last bucket cannot look like a drop."""
    if span not in (60, 300, 3600):
        raise ValueError("Unsupported time span")
    now = int(time.time() if now is None else now)
    step = span // 60
    end = now - now % step
    start = end - span
    since = now - 86400
    series = [0] * 60
    counts = {level: 0 for level in LEVELS[1:]}
    weights = {}
    with store.connect() as db:
        db.execute("BEGIN")
        for index, count in db.execute("""
            SELECT CAST((ts-?)/? AS INTEGER), COUNT(*) FROM events
            WHERE ts>=? AND ts<? GROUP BY 1""", (start, step, start, end)):
            series[index] = count
        volume = db.execute("SELECT COUNT(*) FROM events WHERE ts>=? AND ts<?",
                            (now - 10, now)).fetchone()[0]
        for rule, severity, count in db.execute("""
            SELECT rule_id,json_extract(body,'$.severity'),COUNT(*) FROM alerts
            WHERE ts>=? AND ts<? GROUP BY 1,2""", (since, now)):
            counts[severity] += count
            weights[rule] = max(weights.get(rule, 0), WEIGHTS[LEVELS.index(severity)])
        defender = db.execute("""SELECT COUNT(*) FROM events WHERE source='Defender'
            AND ts>=? AND ts<? AND json_extract(details,'$.event_id') IN (1006,1116)""",
                              (since, now)).fetchone()[0]
        if defender:
            weights["native-defender"] = 85

        def recent(critical):
            condition = " AND json_extract(body,'$.severity')='critical'" if critical else ""
            rows = db.execute("SELECT id,ts,body,case_id FROM alerts JOIN case_links ON id=alert_id WHERE ts>=? AND ts<?" +
                              condition + " ORDER BY ts DESC,id DESC LIMIT 6", (since, now))
            return [dict(json.loads(row["body"]), id=row["id"], ts=row["ts"], case_id=row["case_id"]) for row in rows]

        latest, critical = recent(False), recent(True)
    highest = max(weights.values(), default=0)
    risk = min(100, highest + min(15, max(0, len(weights) - 1) * 5))
    return dict(risk=risk, signals=len(weights), defender=defender, severity=counts,
                latest=latest, critical=critical, series=series, step=step, end=end, now=now,
                rate=volume / 10)


class NetworkContext:
    """Longest-prefix matches against optional local, analyst-supplied CIDR labels."""
    def __init__(self, folder):
        self.prefixes = {4: {}, 6: {}}
        self.status = "No network-context.csv · IP scope only"
        path = folder / "network-context.csv"
        if not path.is_file():
            return
        try:
            with path.open(encoding="utf-8-sig", newline="") as source:
                rows = csv.DictReader(source)
                if rows.fieldnames != ["network", "country", "reputation"]:
                    raise ValueError("Expected network,country,reputation")
                for row in rows:
                    net = ipaddress.ip_network(row["network"])
                    labels = row["country"].strip(), row["reputation"].strip()
                    if any(len(label) > 64 for label in labels):
                        raise ValueError("Label too long")
                    prefixes = self.prefixes[net.version].setdefault(net.prefixlen, {})
                    prefixes[int(net.network_address)] = labels
            self.status = "Loaded local network-context.csv"
        except (OSError, ValueError, TypeError, AttributeError, csv.Error):
            self.prefixes = {4: {}, 6: {}}
            self.status = "Invalid network-context.csv · IP scope only"

    @lru_cache(maxsize=4096)
    def lookup(self, address):
        ip = ipaddress.ip_address(address)
        if ip.is_unspecified:
            scope = "Unspecified"
        elif ip.is_loopback:
            scope = "Loopback"
        elif ip.is_link_local:
            scope = "Link-local"
        elif ip.is_multicast:
            scope = "Multicast"
        elif ip.is_global:
            scope = "Public"
        else:
            scope = "Local / reserved"
        by_length = self.prefixes[ip.version]
        for bits in sorted(by_length, reverse=True):
            shift = ip.max_prefixlen - bits
            match = by_length[bits].get((int(ip) >> shift) << shift)
            if match:
                return scope, *match
        return scope, "", ""
