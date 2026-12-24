"""Local indicator history, YARA and explicit, indicator-only reputation checks."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time

import httpx
import win32crypt
import yara

from .investigations import log
from .analytics import NetworkContext
from .windows_actions import local_file, monitored_folders

PROVIDERS = {
    "VirusTotal": ("ip", "domain", "sha256"),
    "AbuseIPDB": ("ip",),
    "URLhaus": ("domain", "ip"),
    "MalwareBazaar": ("sha256",),
}
DEFAULT_YARA = """rule Windows_PE_header {
    condition:
        filesize >= 64 and uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550
}"""
TTL = 21600


def indicator(value):
    value = value.strip().lower()
    if re.fullmatch("[a-f0-9]{64}", value):
        return "sha256", value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        labels = value.rstrip(".").split(".")
        if (len(labels)<2 or len(value)>253 or not labels[-1].isalpha() or
            not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in labels)):
            raise ValueError("Enter a domain, IP address or SHA-256 hash.") from None
        return "domain", ".".join(labels)
    if "%" in value:
        raise ValueError("Remove the interface suffix.")
    return "ip", str(ip)


def settings(store):
    with store.connect() as db:
        configured = {r[0] for r in db.execute("SELECT name FROM configuration")}
        rule = db.execute("SELECT value FROM configuration WHERE name='yara'").fetchone()
        return dict(providers={p:p in configured for p in PROVIDERS},
                    yara=rule[0] if rule else DEFAULT_YARA)


def configure(store, actor, provider, value):
    if provider == "yara":
        value = value.strip() or DEFAULT_YARA
        try:
            yara.compile(source=value, includes=False)
        except (yara.Error,ValueError) as exc:
            raise ValueError("Invalid YARA expression. Includes are disabled.") from exc
    elif provider not in PROVIDERS:
        raise ValueError("Unknown intelligence provider.")
    elif value:
        if len(value)>512 or not re.fullmatch("[!-~]+",value):
            raise ValueError("Enter the key without spaces.")
        value = win32crypt.CryptProtectData(value.encode(), "Vigil", None, None, None, 1)
    with store.connect() as db:
        db.execute("DELETE FROM configuration WHERE name=?", (provider,))
        if value:
            db.execute("INSERT INTO configuration VALUES(?,?)",(provider,value))
        if provider=="yara":
            db.execute("DELETE FROM intelligence WHERE provider='YARA'")
        log(db,actor,"intel.config",provider+(" updated" if value else " removed"))


def remote(client, provider, kind, value, key):
    if provider == "VirusTotal":
        route = {"sha256":"files", "ip":"ip_addresses", "domain":"domains"}[kind]
        resp = client.get(f"https://www.virustotal.com/api/v3/{route}/{value}",headers={"x-apikey":key})
        if resp.status_code == 404:
            return {"status":"No entry"}
        resp.raise_for_status()
        summary = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return {k:summary[k] for k in ("malicious","suspicious","harmless","undetected")}
    if provider == "AbuseIPDB":
        resp = client.get("https://api.abuseipdb.com/api/v2/check",params={"ipAddress":value},
                          headers={"Key":key, "Accept":"application/json"})
        resp.raise_for_status()
        data = resp.json()["data"]
        return {k:data.get(k) for k in ("abuseConfidenceScore","totalReports","countryCode","lastReportedAt")}
    if provider == "URLhaus":
        resp = client.post("https://urlhaus-api.abuse.ch/v1/host/",data={"host":value},headers={"Auth-Key":key})
        resp.raise_for_status()
        row = resp.json()
        if row["query_status"]=="no_results":
            return {"status":"No entry"}
        if row["query_status"]!="ok":
            raise ValueError("Unexpected URLhaus response")
        return {"url_count":row["url_count"], "first_seen":row.get("firstseen")}
    if provider == "MalwareBazaar":
        resp = client.post("https://mb-api.abuse.ch/api/v1/",headers={"Auth-Key":key},
                           data={"query":"get_info","hash":value})
        resp.raise_for_status()
        payload = resp.json()
        if payload["query_status"]=="hash_not_found":
            return {"status":"No entry"}
        row = payload["data"][0]
        return {k:row.get(k) for k in ("signature","first_seen","file_type","tags")}
    raise ValueError("Unknown intelligence provider.")


def save(store, value, provider, result):
    with store.connect() as db:
        db.execute("INSERT OR REPLACE INTO intelligence VALUES(?,?,?,?)",
                   (value,provider,time.time(),json.dumps(result)))


def inspect(store, actor, raw, provider=None):
    kind, value = indicator(raw)
    now = time.time()
    with store.connect() as db:
        observed = db.execute("SELECT * FROM observed_hashes WHERE digest=?", (value,)).fetchone()
        cached = {r["provider"]:dict(ts=r["ts"],result=json.loads(r["result"]),
                  stale=now-r["ts"]>=TTL) for r in db.execute(
            "SELECT * FROM intelligence WHERE indicator=?", (value,))}
        secret = db.execute("SELECT value FROM configuration WHERE name=?", (provider,)).fetchone()
    store.log(actor,"intel.lookup",f"{provider or 'Local'} · {value}")
    if provider:
        if kind not in PROVIDERS.get(provider, ()):
            raise ValueError("This provider does not accept this indicator type.")
        if not secret:
            raise ValueError("Add a provider key under Settings first.")
        if kind=="ip" and (not ipaddress.ip_address(value).is_global or ipaddress.ip_address(value).is_multicast):
            raise ValueError("Private or reserved addresses stay local.")
        if kind=="domain" and value.endswith((".internal",".local",".localhost",".home",".lan",".test",".invalid")):
            raise ValueError("Local names stay on this endpoint.")
        if provider not in cached or cached[provider]["stale"]:
            try:
                key = win32crypt.CryptUnprotectData(secret[0],None,None,None,1)[1].decode()
                with httpx.Client(trust_env=False,timeout=6,follow_redirects=False) as client:
                    result = remote(client,provider,kind,value,key)
            except Exception as exc:
                store.log(actor,"intel.failed", provider)
                raise ValueError("Lookup failed. Check the key, provider quota and connectivity.") from exc
            save(store,value,provider,result)
            cached[provider] = dict(ts=now,result=result,stale=False)
    local = dict(observed) if observed else {}
    if kind in ("ip", "domain"):
        with store.connect() as db:
            hits = db.execute("""SELECT COUNT(*), MAX(ts) FROM (
                SELECT ts,details FROM events WHERE category='dns' ORDER BY id DESC LIMIT 5000)
                WHERE lower(rtrim(coalesce(json_extract(details,'$.QueryName'),
                    json_extract(details,'$.name'),''),'.'))=?
                OR lower(json_extract(details,'$.answer'))=?""", (value, value)).fetchone()
            local["DNS matches in latest 5000 records"] = hits[0]
            if hits[1]:
                local["Latest DNS match"] = time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(hits[1]))
    if kind=="ip":
        scope,country,reputation = NetworkContext(store.path.parent).lookup(value)
        local.update(scope=scope,country=country or "Unknown",reputation=reputation or "Unrated")
    return dict(indicator=value,kind=kind,local=local,cached=cached,
                providers=[p for p,kinds in PROVIDERS.items() if kind in kinds])


def scan(store, actor, raw):
    # The API accepts an observed hash, never an arbitrary file path.
    kind, digest = indicator(raw)
    with store.connect() as db:
        row = db.execute("SELECT path FROM observed_hashes WHERE digest=?", (digest,)).fetchone()
    if kind!="sha256" or not row:
        raise ValueError("Select a SHA-256 observed by this collector.")
    path = Path(row[0])
    if not path.is_absolute() or len(path.drive)!=2:
        raise ValueError("Only local images can be scanned.")
    return scan_path(store, actor, path, digest, [Path(path.anchor)])


def scan_path(store, actor, path, digest, roots=None):
    try:
        path = local_file(path, roots or monitored_folders(), store.path.parent.resolve())
        with path.open("rb") as f:
            data = f.read(64*1024**2 + 1)
        actual = hashlib.sha256(data).hexdigest()
        if len(data)>64*1024**2 or (digest and actual!=digest):
            raise ValueError("The observed image changed or is above the scan limit.")
        rules = yara.compile(source=settings(store)["yara"], includes=False)
        matches = rules.match(data=data, timeout=5)
    except (OSError, yara.Error) as exc:
        raise ValueError("Local YARA check failed. Verify file access, size and rule complexity.") from exc
    result = {"rules":[m.rule for m in matches], "size":len(data)}
    save(store,actual,"YARA",result)
    store.log(actor,"intel.yara",actual)
    return inspect(store,actor,actual)
