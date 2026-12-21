import os
import secrets
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import app
from demo import sample, SIGNALS


@unittest.skipUnless(os.getenv("TEST_KAFKA"), "Requires an empty, disposable Kafka broker")
class Integration(unittest.TestCase):
    def test_pipeline(self):
        analyst, agent = secrets.token_hex(24), secrets.token_hex(24)
        env = dict(EDR_DB=":memory:", KAFKA_BOOTSTRAP=os.environ["TEST_KAFKA"],
                   ANALYST_KEY=analyst, AGENT_KEYS='{"web":"' + agent + '"}',
                   EDR_DEMO="0", ISOLATION="", ALERT_WEBHOOK="")
        with patch.dict(os.environ, env), TestClient(app) as client:
            self.assertEqual(client.get("/api/dashboard").status_code, 401)
            event = sample(time.time(), SIGNALS[0]).model_dump(mode="json")
            auth = {"Authorization": "Bearer " + agent}
            self.assertEqual(client.post("/api/events", json=event, headers=auth).status_code, 401)
            event["endpoint"] = "web"
            for _ in range(2):
                response = client.post("/api/events", json=event, headers=auth)
                self.assertEqual(response.status_code, 202, response.text)
            normal = sample(time.time(), ("ls", "sh")).model_dump(mode="json")
            normal["endpoint"] = "web"
            self.assertEqual(client.post("/api/events", json=normal, headers=auth).status_code, 202)
            client.headers["Authorization"] = "Bearer " + analyst
            for _ in range(100):
                data = client.get("/api/dashboard").json()
                if len(data["events"]) >= 2:
                    break
                time.sleep(0.15)
            self.assertEqual(len(data["events"]), 2)
            alert, = data["alerts"]
            self.assertEqual(alert["techniques"], ["T1059.004"])
            self.assertEqual(alert["severity"], "critical")
            self.assertEqual(alert["actions"][0]["state"], "Simulated")
            result = client.patch("/api/alerts/" + alert["id"], json={"status": "Resolved"})
            self.assertEqual(result.status_code, 200)
            self.assertEqual(client.get("/api/dashboard").json()["alerts"][0]["status"], "Resolved")
