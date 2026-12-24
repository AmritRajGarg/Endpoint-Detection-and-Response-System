"""Local, bounded Isolation Forest for closed windows of committed telemetry."""
import json
import math
import random
import statistics
import time
from functools import lru_cache
from threading import Lock

from .investigations import log

STEP = 10
WARMUP = 30
HISTORY = 720
SAMPLE = 128
TREES = 48
THRESHOLD = .62
FEATURES = ("Process starts", "New remote sockets", "CPU %", "Memory %", "Disk used %")
# Minimum increase above the median before reporting a significant upward shift.
FLOORS = (5, 12, 20, 6, 2)
SCHEMA = """
CREATE TABLE behavior (
 start INTEGER PRIMARY KEY,
 state TEXT NOT NULL CHECK(state IN ('Learning','Typical','Flagged','Incomplete')),
 accepted INTEGER NOT NULL, report TEXT NOT NULL,
 reviewer TEXT, reviewed REAL
);
CREATE INDEX behavior_training ON behavior(accepted, start);
CREATE INDEX behavior_flags ON behavior(state, start);
CREATE INDEX account_failures ON audit(actor,action,ts);
CREATE INDEX sessions_by_account ON sessions(name, expires);
CREATE INDEX jobs_by_case ON jobs(case_id,id);
"""


@lru_cache(maxsize=SAMPLE+1)
def adjustment(n):
    """Expected residual path length of an unsuccessful binary search."""
    if n <= 1:
        return 0.
    return 2*sum(1/i for i in range(1,n)) - 2*(n-1)/n


def tree(rows, limit, rng):
    if not limit or len(rows)<2:
        return adjustment(len(rows))
    ranges = []
    for j, column in enumerate(zip(*rows)):
        low, high = min(column), max(column)
        if high>low:
            ranges.append((j,low,high))
    if not ranges:
        return adjustment(len(rows))
    j, low, high = rng.choice(ranges)
    cut = min(math.nextafter(high,low),low+rng.random()*(high-low))
    left, right = [], []
    for row in rows:
        (left if row[j]<=cut else right).append(row)
    return j, cut, tree(left,limit-1,rng), tree(right,limit-1,rng)


def path(node, values):
    length = 0
    while isinstance(node,tuple):
        j, cut, left, right = node
        node = left if values[j]<=cut else right
        length += 1
    return length + node


class IsolationForest:
    """Random sub-samples and axis-aligned splits, with deterministic local replay."""
    def __init__(self, rows):
        n = min(SAMPLE,len(rows))
        if n<2:
            raise ValueError("At least two baseline windows are required.")
        rng = random.Random(1847)
        self.forest = [tree(rng.sample(rows,n),math.ceil(math.log2(n)),rng) for _ in range(TREES)]
        self.normalizer = adjustment(n)
        self.medians, self.bounds = [], []
        for column, floor in zip(zip(*rows),FLOORS):
            mid = statistics.median(column)
            mad = statistics.median(abs(x-mid) for x in column)
            self.medians.append(round(mid,2))
            self.bounds.append(max(floor,6*1.4826*mad))

    def score(self, values):
        length = sum(path(t,values) for t in self.forest)/len(self.forest)
        return 2**(-length/self.normalizer)

    def classify(self, values):
        score = self.score(values)
        shifts = [(v-m)/b for v,m,b in zip(values,self.medians,self.bounds)]
        strong = max(shifts)>=2
        reasons = [i for i,s in enumerate(shifts) if s>=1]
        # A constant feature cannot be split by a tree. Keep the fallback explicit.
        method = None
        if reasons and score>=THRESHOLD:
            method = "Isolation Forest"
        elif strong:
            method = "Large increase above median"
        return dict(score=round(score,4),medians=self.medians,
                    reasons=reasons if method else [],method=method)


def measure(db, start):
    row = db.execute("""
      SELECT count(*) FILTER(WHERE source='Processes' AND category='process' AND action='Started'),
             count(*) FILTER(WHERE source='Connections' AND action='Observed' AND category='network'
                AND coalesce(json_extract(details,'$.startup'),0)=0 AND json_extract(details,'$.remote')!=''),
             count(DISTINCT cast(ts AS INTEGER)) FILTER(WHERE category='metrics' AND source='System'),
             avg(json_extract(details,'$.cpu')) FILTER(WHERE category='metrics' AND source='System'),
             avg(json_extract(details,'$.ram')) FILTER(WHERE category='metrics' AND source='System'),
             avg(json_extract(details,'$.disk')) FILTER(WHERE category='metrics' AND source='System')
      FROM events WHERE ts>=? AND ts<?""",(start,start+STEP)).fetchone()
    values = list(row[:2])+[round(v,2) if v is not None else None for v in row[3:]]
    return values, row[2]


def unpack(row):
    return dict(json.loads(row["report"]),start=row["start"],state=row["state"],
                reviewer=row["reviewer"],reviewed=row["reviewed"])


class Behavior:
    def __init__(self, store):
        self.store = store
        self.lock = Lock()
        self.reset_model()
        self.next_start = (int(time.time())//STEP+1)*STEP
        self.dropped = 0

    def reset_model(self):
        self.model, self.signature = None, None

    def tick(self, snapshot, now=None):
        now = time.time() if now is None else now
        # Skip partial startup buckets, suspended time, and windows still in the write queue.
        if now<self.next_start+STEP+1 or snapshot.get("buffered",0):
            return None
        if now-self.next_start>STEP*3:
            self.next_start = (int(now)//STEP+1)*STEP
            self.dropped = snapshot.get("lost",0)
            return None
        sources = snapshot.get("sources",{})
        gaps = [name for name in ("System","Processes","Connections")
                if sources.get(name,{}).get("state") not in ("active","degraded")
                or "retrying" in sources.get(name,{}).get("detail","")]
        dropped = snapshot.get("lost",0)
        if dropped!=self.dropped:
            gaps.append("Collector queue loss")
        report = self.record(self.next_start,gaps)
        self.dropped = dropped
        self.next_start += STEP
        return report

    def record(self, start, gaps=()):
        with self.lock, self.store.connect() as db:
            existing = db.execute("SELECT * FROM behavior WHERE start=?",(start,)).fetchone()
            if existing:
                return unpack(existing)
            values, count = measure(db,start)
            gaps = list(gaps)
            if count<4 or any(v is None or not 0<=v<=100 for v in values[2:]):
                gaps.append("Insufficient resource readings")
            report = dict(values=values,readings=count,gaps=gaps,medians=[],score=None,method=None,reasons=[])
            history = db.execute("""SELECT start,report FROM behavior
                WHERE accepted=1 AND start<? ORDER BY start DESC LIMIT ?""",(start,HISTORY)).fetchall()
            report["samples"] = len(history)
            if gaps:
                state = "Incomplete"
            elif len(history)<WARMUP:
                state = "Learning"
            else:
                signature = (history[0][0],history[-1][0],len(history))
                if self.signature!=signature:
                    rows = [json.loads(r[1])["values"] for r in history]
                    self.model = IsolationForest(rows)
                    self.signature = signature
                report.update(self.model.classify(values))
                state = "Flagged" if report["method"] else "Typical"
            db.execute("INSERT INTO behavior(start,state,accepted,report) VALUES(?,?,?,?)",
                       (start,state,int(state in ("Learning","Typical")),json.dumps(report)))
            if state=="Flagged":
                log(db,"Vigil","behavior.flag",f"{start} · {report['method']}")
            return dict(report,start=start,state=state,reviewer=None,reviewed=None)

    def summary(self):
        with self.store.connect() as db:
            db.execute("BEGIN")
            recent = [unpack(r) for r in db.execute("SELECT * FROM behavior ORDER BY start DESC LIMIT 60")]
            flagged = [unpack(r) for r in db.execute(
                "SELECT * FROM behavior WHERE state='Flagged' ORDER BY start DESC LIMIT 30")]
            size = db.execute("SELECT count(*) FROM (SELECT 1 FROM behavior WHERE accepted=1 LIMIT ?)",
                              (HISTORY,)).fetchone()[0]
            return dict(step=STEP,warmup=WARMUP,capacity=HISTORY,samples=size,features=FEATURES,
                        recent=recent,flagged=flagged,threshold=THRESHOLD,trees=TREES)

    def review(self, start, actor):
        with self.lock, self.store.connect() as db:
            if not db.execute("""UPDATE behavior SET reviewer=?,reviewed=? WHERE start=?
                AND state='Flagged' AND reviewed IS NULL""",(actor,time.time(),start)).rowcount:
                raise ValueError("Window already reviewed, expired or not flagged.")
            log(db,actor,"behavior.review",start)

    def reset(self, actor):
        with self.lock, self.store.connect() as db:
            db.execute("DELETE FROM behavior")
            self.reset_model()
            log(db,actor,"behavior.reset","Removed local baseline and behavioral history")
