"""Isolated tests for the standalone Windows milestone. No real user accounts."""
import importlib.util
import os
import queue
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from vigil_windows.storage import MIGRATIONS, Store

WINDOWS_READY = sys.platform == "win32" and all(
    importlib.util.find_spec(package)
    for package in ("win32evtlog", "psutil", "watchdog", "argon2", "fastapi", "httpx")
)
if WINDOWS_READY:
    from fastapi.testclient import TestClient
    from vigil_windows.agent import Agent
    from vigil_windows.app import create_app
    from vigil_windows.auth import Accounts, COOKIE
    from vigil_windows.eventlog import parse_event, redact
    from vigil_windows.files import inspect_image


def sample(ts, pid=42):
    return dict(ts=ts, category="process", source="Processes", action="Started",
                pid=pid, details={"name": "unit-test.exe"})


class StorageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "vigil.db"

    def test_migrate_and_reopen(self):
        db = sqlite3.connect(self.path)
        db.executescript(MIGRATIONS[0] + "PRAGMA user_version=1; UPDATE settings SET days=5;")
        db.close()
        store = Store(self.path)
        self.assertEqual(store.retention(), 5)
        rows = store.save([sample(1), sample(2), sample(3, 17)])
        another = Store(self.path)
        self.assertEqual(another.history(after=1), rows[1:])
        self.assertEqual(another.history(before=3, limit=1), [rows[1]])
        self.assertEqual(another.history(pid=17, start=3, end=3), [rows[2]])
        self.assertEqual(another.history(category="dns"), [])
        with another.connect() as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    def test_atomic_batch_and_cleanup(self):
        store = Store(self.path)
        with self.assertRaises(KeyError):
            store.save([sample(5), {}])
        self.assertEqual(store.history(), [])
        store.set_retention("test", 1)
        live = sample(time.time())
        store.save([sample(5), live])
        store.clean()
        self.assertEqual(len(store.history()), 1)
        self.assertEqual(store.actions(1)[0]["action"], "retention.changed")


@unittest.skipUnless(WINDOWS_READY, "Requires requirements-windows.txt on Windows")
class SensorTest(unittest.TestCase):
    def test_security_record_and_redaction(self):
        xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>4688</EventID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/>
          <EventRecordID>12</EventRecordID></System>
          <EventData><Data Name="NewProcessId">0x2a</Data>
          <Data Name="CommandLine">secret</Data><Data Name="NewProcessName">app.exe</Data></EventData>
          </Event>"""
        category, action, pid, data = parse_event("Security", xml)
        self.assertEqual((category, action, pid), ("process", "Created", 42))
        self.assertNotIn("CommandLine", data)
        self.assertNotIn("example-token", redact("tool --token=example-token"))

    def test_sensor_mapping(self):
        for source, number, category in (("Sysmon", 22, "dns"), ("Security", 4625, "auth"),
                                          ("Defender", 1116, "defender"), ("Sysmon", 13, "registry")):
            raw = f'<Event><System><EventID>{number}</EventID><TimeCreated SystemTime="a"/></System></Event>'
            self.assertEqual(parse_event(source, raw)[0], category)

    def test_local_interpreter_metadata(self):
        result = inspect_image(sys.executable)
        self.assertEqual(len(result["sha256"]), 64)
        self.assertTrue(result["signature"])
        agent = Agent(Path.cwd())
        agent.health("Processes", "starting", "")
        agent.scan_processes()
        self.assertEqual(agent.processes[os.getpid()]["ppid"], os.getppid())

    def test_queue_overflow_visible(self):
        agent = Agent(Path.cwd())
        agent.events = queue.Queue(maxsize=1)
        agent.health("test", "active", "")
        for _ in range(2):
            agent.emit("test", "file", "Modified")
        self.assertEqual(agent.snapshot()["lost"], 1)

    def test_real_folder_notification(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            agent = Agent(folder / "data")
            agent.health("Folders", "starting", "")
            with patch("vigil_windows.agent.shell.SHGetFolderPath", return_value=temp), \
                    patch("vigil_windows.agent.Path.home", return_value=folder):
                worker = threading.Thread(target=agent.watch_folders)
                worker.start()
                try:
                    deadline = time.monotonic() + 5
                    while agent.snapshot()["sources"]["Folders"]["state"] == "starting":
                        if time.monotonic() > deadline:
                            self.fail("Folder sensor did not start")
                        time.sleep(0.05)
                    target = folder / "file-check.txt"
                    target.write_text("Verification")
                    event = agent.events.get(timeout=5)
                    self.assertEqual(Path(event["details"]["path"]), target)
                    self.assertEqual(event["action"], "Created")
                finally:
                    agent.stop.set()
                    worker.join(4)
                self.assertFalse(worker.is_alive())

    def test_registry_diff_without_changing_windows(self):
        key = ("HKCU", "Run", "64", "Sample")
        snapshots = [({}, 0), ({key: "first"}, 0), ({key: "second"}, 0), ({}, 0)]
        agent = Agent(Path.cwd())
        agent.health("Startup registry", "starting", "")
        with patch("vigil_windows.agent.startup_values", side_effect=snapshots):
            for _ in snapshots:
                agent.scan_registry()
        self.assertEqual([agent.events.get_nowait()["action"] for _ in range(3)],
                         ["Added", "Modified", "Removed"])


class TestSource:
    """Controlled input for API tests with no live Windows subscriptions."""
    def __init__(self):
        self.events = queue.Queue()
        self.processes = {}
        self.network = {}
        self.running = False

    def snapshot(self):
        return {"running": self.running}

    def start(self):
        self.running = True

    def close(self):
        self.running = False


@unittest.skipUnless(WINDOWS_READY, "Requires requirements-windows.txt on Windows")
class ApiTest(unittest.TestCase):
    base = "http://127.0.0.1:8787"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "vigil.db")
        self.source = TestSource()
        self.accounts = Accounts(self.store)
        self.password = os.urandom(24).hex()
        self.accounts.create(None, "owner", self.password, "admin")
        client = TestClient(create_app(self.store, self.source, 8787), base_url=self.base)
        self.client = self.enterContext(client)

    def login(self, user="owner"):
        result = self.client.post("/api/login", json={"name": user, "password": self.password})
        self.assertEqual(result.status_code, 200)
        return result

    def test_overview_and_assets(self):
        self.assertEqual(self.client.get("/api/overview").status_code, 401)
        for name in ("console", "common", "inventories", "overview"):
            response = self.client.get(f"/ui/{name}.js")
            self.assertIn("javascript", response.headers["content-type"])
        self.assertIn("script-src 'self'", self.client.get("/").headers["content-security-policy"])
        self.login()
        self.assertEqual(self.client.get("/api/overview?span=1").status_code, 422)
        self.assertEqual(self.client.get("/api/overview?span=300").json()["step"], 5)
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws?view=overview&span=3600",
                                           headers={"origin": self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"], "heartbeat")
            summary = ws.receive_json()["summary"]
            self.assertEqual(summary["step"], 60)
            self.assertEqual(summary["series"], [0] * 60)

    def test_changes_stream_and_filtered_history(self):
        self.login()
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws?view=changes", headers={"origin": self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"], "heartbeat")
            self.source.events.put(sample(time.time()))
            self.source.events.put(dict(sample(time.time()), source="Folders", category="file"))
            for _ in range(5):
                packet = ws.receive_json()
                if packet["type"] == "events":
                    break
            self.assertEqual([r["category"] for r in packet["events"]], ["file"])
            self.assertEqual(self.client.get("/api/events?category=changes&severity=info").json(),
                             packet["events"])
            self.assertEqual(self.client.get("/api/events?severity=invalid").status_code, 422)

    def test_session_and_origin(self):
        self.assertEqual(self.client.get("/api/events").status_code, 401)
        headers = self.login().headers["set-cookie"].lower()
        self.assertIn("httponly", headers)
        self.assertIn("samesite=strict", headers)
        self.assertEqual(self.client.get("/api/events", headers={"Origin": "https://other.invalid"}).status_code, 403)
        self.assertEqual(self.client.get("/api/events", headers={"Host": "other.invalid"}).status_code, 403)
        self.assertEqual(self.client.get("/api/me").json()["role"], "admin")
        token = self.client.cookies.get(COOKIE)
        with self.store.connect() as db:
            self.assertNotIn(self.password, db.execute("SELECT password FROM users").fetchone()[0])
            self.assertNotEqual(token, db.execute("SELECT digest FROM sessions").fetchone()[0])
        self.client.post("/api/logout", json={})
        self.assertIsNone(self.accounts.resolve(token))

    def test_access_and_audit(self):
        self.login()
        user = {"name": "reader", "role": "analyst", "password": self.password}
        self.assertEqual(self.client.post("/api/users", json=user).status_code, 201)
        self.assertEqual(self.client.patch("/api/users/owner", json={"disabled": True}).status_code, 400)
        self.login("reader")
        self.assertEqual(self.client.put("/api/settings", json={"days": 3}).status_code, 403)
        self.assertEqual(self.client.get("/api/users").status_code, 403)
        self.accounts.set_disabled("owner", "reader", True)
        self.assertEqual(self.client.get("/api/processes").status_code, 401)
        self.assertIn("user.disabled", {e["action"] for e in self.store.actions(20)})

    def test_socket_delivery_after_commit(self):
        self.login()
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws", headers={"origin": self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"], "heartbeat")
            self.source.events.put(sample(time.time()))
            packet = ws.receive_json()
            while packet["type"] == "heartbeat":
                packet = ws.receive_json()
            self.assertEqual(packet["events"], self.client.get("/api/events").json())

    def test_socket_requires_session_and_origin(self):
        from starlette.websockets import WebSocketDisconnect

        def rejected(origin):
            with self.assertRaises(WebSocketDisconnect):
                with self.client.websocket_connect("ws://127.0.0.1:8787/ws", headers={"origin": origin}):
                    self.fail("Unexpected WebSocket acceptance")

        rejected(self.base)
        self.login()
        rejected("https://other.invalid")

    def test_detection_api_and_reader_permissions(self):
        self.login()
        row = sample(time.time())
        row["details"] = {"name": "whoami.exe"}
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws?view=alerts",
                                           headers={"origin": self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"], "heartbeat")
            self.source.events.put(row)
            for _ in range(6):
                packet = ws.receive_json()
                if packet["type"] == "detections":
                    break
            self.assertEqual(packet["type"], "detections")
        alert, = self.client.get("/api/alerts").json()
        self.assertEqual(packet["alerts"], [alert])
        self.assertEqual(alert["technique"], "T1033")
        evidence = self.client.get(f"/api/alerts/{alert['id']}/evidence").json()
        self.assertEqual(evidence[0]["id"], alert["evidence"][0])
        self.accounts.create("owner", "reader", self.password, "analyst")
        self.login("reader")
        entry = dict(rule="identity", field="Name", value="whoami.exe", reason="Test")
        self.assertEqual(self.client.post("/api/allowlist", json=entry).status_code, 403)
        self.assertEqual(self.client.get("/api/allowlist").status_code, 403)
        self.assertEqual(self.client.get("/api/alerts").status_code, 200)

    def test_defender_push_on_inventory_view(self):
        self.login()
        event = dict(ts=time.time(), category="defender", action="Threat detected",
                     pid=None, source="Defender", details={"event_id": 1116})
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws?view=network",
                                           headers={"origin": self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"], "heartbeat")
            self.source.events.put(event)
            for _ in range(8):
                packet = ws.receive_json()
                if packet["type"] == "alert":
                    self.assertEqual(packet["event"]["details"]["event_id"], 1116)
                    return
            self.fail("No Defender alert delivered")

    def test_expired_session_and_invalid_credentials(self):
        self.login()
        with self.store.connect() as db:
            db.execute("UPDATE sessions SET expires=0")
        self.assertEqual(self.client.get("/api/health").status_code, 401)
        invalid = self.client.post("/api/login", json={"name": "?", "password": self.password})
        self.assertNotIn(self.password, invalid.text)
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.post("/api/login", json={"name":"owner", "password":"wrong"}).status_code, 401)


if __name__ == "__main__":
    unittest.main()
