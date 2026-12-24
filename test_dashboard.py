"""Read models and migrations for the Windows SOC console."""
import tempfile
import unittest
from pathlib import Path

from vigil_windows.analytics import NetworkContext, overview
from vigil_windows.storage import Store


def record(ts, category="process", source="Processes", **details):
    return dict(ts=ts, pid=42, category=category, source=source,
                action="Started", details=details)


class DashboardTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / "vigil.db")

    def test_closed_series_and_rate(self):
        now = 180000
        self.store.save([record(now + offset) for offset in (-61, -60, -11, -10, -0.1, 0, 5)])
        s = overview(self.store, 60, now)
        self.assertEqual(len(s["series"]), 60)
        self.assertEqual(sum(s["series"]), 4)
        self.assertEqual(s["series"][0], 1)
        self.assertEqual(s["series"][-1], 1)
        self.assertEqual(s["rate"], 0.2)
        self.assertEqual(s["risk"], 0)
        hour = overview(self.store, 3600, now + 3)
        self.assertEqual(hour["step"], 60)
        self.assertEqual(hour["end"], now)
        self.assertEqual(hour["series"][-1], 4)
        with self.assertRaises(ValueError):
            overview(self.store, 30)

    def test_risk_counts_distinct_rules_and_native_detections(self):
        self.store.save([record(5000, name="whoami.exe"),
                         record(99990, name="whoami.exe"), record(99999, name="whoami.exe"),
                         record(99999, "defender", "Defender", event_id=1116),
                         record(99999, "defender", "Defender", event_id=1006)])
        s = overview(self.store, now=100000)
        self.assertEqual((s["signals"], s["defender"], s["risk"]), (2, 2, 90))
        self.assertEqual(sum(s["severity"].values()), 2)
        self.assertEqual(len(s["latest"]), 2)
        self.assertEqual(s["critical"], [])
        self.assertEqual(len(self.store.history(severity="critical")), 2)
        self.assertEqual(overview(self.store, now=200000)["risk"], 0)

    def test_combined_changes_and_paging(self):
        rows = self.store.save([record(5, "file", "Folders"), record(6),
                                record(7, "registry", "Startup registry")])
        self.assertEqual(self.store.history(category="changes", severity="info"), rows[::-2])
        self.assertEqual(self.store.history(category="changes", before=3), [rows[0]])
        self.assertEqual(self.store.history(category="changes", severity="high"), [])

    def test_migrate_old_alerts_and_cleanup(self):
        rows = self.store.save([record(11, name="whoami.exe"),
                                record(12, "defender", "Defender", event_id=1006)])
        import sqlite3
        from vigil_windows.storage import MIGRATIONS
        path = self.root / "legacy.db"
        with self.store.connect() as source:
            db = sqlite3.connect(path)
            db.executescript("".join(MIGRATIONS[:3]) + "PRAGMA user_version=3;")
            for name in ("events", "alerts"):
                for record_row in source.execute("SELECT * FROM " + name):
                    db.execute("INSERT INTO " + name + " VALUES(" + ",".join("?"*len(record_row)) + ")", tuple(record_row))
            db.commit()
            db.close()
        migrated = Store(path)
        self.assertTrue(migrated.alerts()[0]["case_id"])
        self.assertEqual(migrated.history(), rows[::-1])
        with migrated.connect() as db:
            db.execute("DELETE FROM events")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM event_levels").fetchone()[0], 0)

    def test_optional_network_labels_and_address_families(self):
        self.assertEqual(NetworkContext(self.root).lookup("::1"), ("Loopback", "", ""))
        source = self.root / "network-context.csv"
        source.write_text("network,country,reputation\n192.0.2.0/24,XX,review\n"
                          "192.0.2.1,XY,known\n2001:db8::/32,XZ,review\n", encoding="utf-8")
        context = NetworkContext(self.root)
        self.assertEqual(context.lookup("192.0.2.1")[1:], ("XY", "known"))
        self.assertEqual(context.lookup("192.0.2.3")[1:], ("XX", "review"))
        self.assertEqual(context.lookup("2001:db8::a")[1:], ("XZ", "review"))
        self.assertEqual(context.lookup("127.0.0.1"), ("Loopback", "", ""))
        source.write_text("invalid\n", encoding="utf-8")
        self.assertIn("Invalid", NetworkContext(self.root).status)
