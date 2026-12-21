import asyncio
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from demo import SIGNALS, sample
from detection import RULES
from ledger import Ledger
from response import deliver


class DetectionTest(unittest.TestCase):
    def test_rules(self):
        for values, tag in zip(SIGNALS, ["T1059.004", "T1105", "T1016", "T1053.003",
                                         "T1003.008", "T1105"], strict=True):
            process = sample(time.time(), values)
            self.assertEqual([r.techniques for r in RULES if r.matches(process)], [[tag]])
        self.assertFalse(any(r.matches(sample(time.time(), ("bash", "systemd"))) for r in RULES))

    def test_restart_and_replay(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "edr.db"
            ledger = Ledger(path, {}, "")
            event = sample(time.time(), SIGNALS[0])
            ledger.record(event)
            ledger.db.close()
            ledger = Ledger(path, {}, "")
            ledger.record(event)
            self.assertEqual(len(ledger.snapshot()["alerts"]), 1)
            ledger.db.close()

    def test_actions(self):
        event = sample(time.time(), SIGNALS[0])
        ledger = Ledger(":memory:", {event.endpoint: "a" * 40}, "https://example.invalid/alert")
        self.addCleanup(ledger.db.close)
        ledger.record(event)
        calls = []

        def service(request):
            calls.append(request.method)
            if request.url.host == "example.invalid":
                self.assertIn("Idempotency-Key", request.headers)
                return httpx.Response(204)
            self.assertEqual(request.headers["authorization"], "Bearer fake")
            if request.method == "POST":
                return httpx.Response(201, json=dict(id="test-1", status="Pending"))
            return httpx.Response(200, json=dict(id="test-1", status="Succeeded"))

        async def exercise():
            async with httpx.AsyncClient(transport=httpx.MockTransport(service)) as client:
                for state in ("Queued", "Pending"):
                    for job in ledger.db.execute("SELECT * FROM jobs WHERE state=?", (state,)).fetchall():
                        await deliver(ledger, client, job, "fake")

        asyncio.run(exercise())
        self.assertEqual(calls, ["POST", "POST", "GET"])
        actions = ledger.snapshot()["alerts"][0]["actions"]
        self.assertEqual({a["state"] for a in actions}, {"Delivered", "Succeeded"})
        another = sample(time.time(), SIGNALS[0])
        another.endpoint = event.endpoint
        ledger.record(another)
        self.assertIn("Duplicate", {a["state"] for a in ledger.snapshot()["alerts"][0]["actions"]})

    def test_stale_critical(self):
        event = sample(time.time() - 1000, SIGNALS[0])
        ledger = Ledger(":memory:", {event.endpoint: "b" * 40}, "")
        self.addCleanup(ledger.db.close)
        ledger.record(event)
        self.assertEqual(ledger.snapshot()["alerts"][0]["actions"][0]["state"], "Stale")
