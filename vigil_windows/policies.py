"""Bounded Windows rule editing and isolated replay with the live matcher."""
from collections import defaultdict
from functools import lru_cache
import json
import sqlite3
import yaml

from .engine import RULES, SCHEMA, Rule, evaluate
from .investigations import log

MODES = ("Monitor", "Assisted", "Automatic")


class RuleLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value) or any(not isinstance(k, str) for k in mapping):
            raise ValueError("Use unique text keys in every mapping.")
        return mapping


@lru_cache(maxsize=128)
def parse(text):
    try:
        depth = 0
        for n, event in enumerate(yaml.parse(text, Loader=RuleLoader)):
            if getattr(event, "anchor", None) or n > 400:
                raise ValueError("Aliases, anchors and oversized rules are unsupported.")
            depth += isinstance(event, yaml.events.CollectionStartEvent)
            depth -= isinstance(event, yaml.events.CollectionEndEvent)
            if depth > 8:
                raise ValueError("Rule is nested too deeply.")
        doc = yaml.load(text, Loader=RuleLoader)
        if not isinstance(doc, dict) or set(doc) - {
                "title", "id", "level", "logsource", "tags", "detection", "correlation"}:
            raise ValueError("Use one Windows rule with supported fields.")
        if not isinstance(doc["title"], str) or not 1 <= len(doc["title"].strip()) <= 140:
            raise ValueError("Enter a title of 1 to 140 characters.")
        if len(doc["id"]) > 64 or set(doc["logsource"]) != {"product", "category"}:
            raise ValueError("Check rule ID and log source.")
        if "correlation" in doc:
            window = doc["correlation"]
            if (not isinstance(window["group"], list) or type(window["seconds"]) is not int
                    or type(window["count"]) is not int):
                raise ValueError("Use a group list and integer count and seconds.")
        return Rule(doc)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise ValueError("Invalid YAML" + (f" on line {mark.line+1}" if mark else "")) from exc
    except (KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        raise ValueError("Check the required fields, selection and tag formats.") from exc


def registry(db):
    rules = dict(RULES)
    options = {}
    for r in db.execute("SELECT * FROM policies"):
        if r["source"]:
            rules[r["rule_id"]] = parse(r["source"])
        options[r["rule_id"]] = dict(r)
    return rules, options


def active(db):
    rules, options = registry(db)
    index = defaultdict(list)
    for key, rule in rules.items():
        if options.get(key, {}).get("enabled", True):
            index[rule.category].append(rule)
    return index, {k: row["response"] for k, row in options.items()}


def choices(rule):
    operations = ["off", "notify", "scan"]
    if rule.category == "process":
        operations.append("terminate")
    if rule.category == "network":
        operations.append("block")
    if rule.category == "file":
        operations.append("quarantine")
    return operations


def catalog(store):
    with store.connect() as db:
        rules, options = registry(db)
        result = []
        for k, rule in rules.items():
            row = options.get(k, {})
            result.append(dict(rule.meta, enabled=bool(row.get("enabled", True)),
                               response=row.get("response", "off"), actions=choices(rule),
                               custom=k not in RULES, yaml=row.get("source") or rule.source))
        return result


def change(store, actor, key, enabled, response, source=None, create=False, expected_mode=None):
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        rules, options = registry(db)
        if create and (key in rules or not source):
            raise ValueError("Use a unique ID for a new custom rule.")
        if not create and key not in rules:
            raise ValueError("Unknown rule.")
        if source is not None and key in RULES:
            raise ValueError("Duplicate the built-in rule under a new ID to edit it.")
        if create and len(rules)-len(RULES) >= 100:
            raise ValueError("Up to 100 local custom rules are supported.")
        previous = options.get(key, {})
        if source is not None:
            rule = parse(source)
            if rule.id != key:
                raise ValueError("Keep the saved ID or create a new rule.")
            response = "off"
        else:
            source = previous.get("source")
            rule = rules[key]
        if response not in choices(rule):
            raise ValueError("Action unavailable for this rule category.")
        if response != "off":
            selected = db.execute("SELECT value FROM configuration WHERE name='mode'").fetchone()[0]
            if expected_mode != selected or selected == "Monitor":
                raise ValueError("Review the current operating mode before assigning actions.")
        if not enabled:
            response = "off"
        db.execute("INSERT OR REPLACE INTO policies VALUES(?,?,?,?)",
                   (key, source, int(enabled), response))
        db.execute("DELETE FROM hits WHERE rule_id=?", (key,))
        db.execute("""UPDATE jobs SET status='Cancelled',result='Rule changed',updated=unixepoch()
            WHERE rule_id=? AND parent IS NULL AND status IN ('Pending','Queued','Preparing')""", (key,))
        log(db, actor, "rule.create" if create else "rule.change",
            f"{key} · enabled={enabled} · response={response}")
        return rule.meta


def replay(store, text, sample):
    rule = parse(text)
    if sample.strip():
        try:
            items = json.loads(sample)
            if not isinstance(items, list):
                items = [items]
            if not 1 <= len(items) <= 100:
                raise ValueError("Use 1–100 sample events.")
            events = []
            for index, r in enumerate(items):
                if not isinstance(r, dict) or not isinstance(r.get("details"), dict):
                    raise ValueError("Each event needs a details object.")
                ts = float(r.get("ts", index+1))
                if not 0 <= ts < 10**11:
                    raise ValueError("Use Unix seconds.")
                events.append(dict(category=r.get("category", rule.category),
                                   source=r.get("source", "Processes"), action=r.get("action", "Started"),
                                   ts=ts, pid=r.get("pid"), details=r["details"]))
        except (ValueError, TypeError, RecursionError, OverflowError) as exc:
            raise ValueError("Use a JSON event or array with a details object and valid timestamps.") from exc
    else:
        events = store.history(limit=500, category=rule.category)[::-1]
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(SCHEMA)
        fired = []
        for i, event in enumerate(events):
            for hit in evaluate(db, dict(event, id=event.get("id", i+1)), {}, {rule.category: [rule]}):
                fired.append(hit["evidence"])
        return dict(rule=rule.meta, tested=len(events), matches=fired)
    except (TypeError, AttributeError, OverflowError, sqlite3.Error) as exc:
        raise ValueError("Event fields must match the Windows telemetry schema.") from exc
    finally:
        db.close()
