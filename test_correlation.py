"""Exercise every shipped rule against positive and negative telemetry."""
import tempfile
import unittest
from pathlib import Path

from detection import RULES as LINUX
from demo import sample
from ledger import Ledger
from vigil_windows.engine import RULES, Rule
from vigil_windows.storage import Store

# These are inert record fragments. The test never executes a command.
PROCESS_CASES = {
    "ps-encoded": ("pwsh", " -EncodedCommand ", ""),
    "ps-hidden": ("powershell", " -WindowStyle Hidden", ""),
    "ps-office": ("pwsh", "", "excel"),
    "ps-download": ("powershell", " Invoke-WebRequest", ""),
    "ps-task": ("pwsh", " Register-ScheduledTask", ""),
    "task-create": ("schtasks", " /create", ""),
    "task-change": ("schtasks", " /change", ""),
    "service-create": ("sc", " create ", ""),
    "service-change": ("sc", " config x binpath=", ""),
    "mshta-web": ("mshta", " https://example.invalid", ""),
    "regsvr-web": ("regsvr32", " https://example.invalid", ""),
    "dll-temp": ("rundll32", r" C:\temp\sample", ""),
    "shadow-remove": ("vssadmin", " delete shadows", ""),
    "backup-remove": ("wbadmin", " delete catalog", ""),
    "account-create": ("net", " user example /add", ""),
    "group-add": ("net", " localgroup example /add", ""),
    "host-info": ("systeminfo", "", ""),
    "identity": ("whoami", "", ""),
    "connections": ("netstat", " -ano", ""),
    "shares": ("net", " view", ""),
    "web-shell": ("powershell", "", "w3wp"),
}


def event(category, source, action, **details):
    return dict(category=category, source=source, action=action, pid=64, ts=1000, details=details)


def process(name, flags="", parent=""):
    return event("process", "Processes", "Started", name=name + ".exe",
                 path="C:\\Windows\\" + name + ".exe", parent=parent + ".exe",
                 command=name + ".exe" + flags)


def auth(number, user="alice", **extra):
    return event("auth", "Security", "Logon", event_id=number, TargetUserName=user,
                 IpAddress="192.0.2.4", **extra)


def connection(port, name="test.exe"):
    return event("network", "Connections", "Observed", remote=f"8.8.8.8:{port}",
                 state="ESTABLISHED", started=50, name=name)


def file_write(number):
    return event("file", "Folders", "Modified", path=f"C:\\docs\\{number}.txt")


class RuleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.db"
        self.store = Store(self.path)

    def test_all_linux_rules(self):
        cases = [("bash","nginx"), ("wget","apache2"), ("crontab","systemd"),
                 ("ifconfig","bash"), ("unshadow","bash"), ("sudo","nginx"),
                 ("useradd","nginx"), ("whoami","nginx")]
        covered = set()
        for pair in cases:
            item = sample(1000, pair)
            rule, = [r for r in LINUX if r.matches(item)]
            covered.add(rule.id)
            self.assertTrue(rule.tactics and rule.techniques)
            self.assertFalse(rule.matches(sample(1000, ("true", pair[1]))))
        self.assertEqual(covered, {r.id for r in LINUX})

    def test_linux_exact_allowlist(self):
        item = sample(1000, ("sudo", "nginx"))
        rule, = [r for r in LINUX if r.matches(item)]
        ledger = Ledger(":memory:", {}, "", [dict(rule_id=rule.id, endpoint=item.endpoint, Image=item.Image)])
        self.addCleanup(ledger.db.close)
        ledger.record(item)
        self.assertEqual(ledger.snapshot()["alerts"], [])
        self.assertEqual(len(ledger.snapshot()["events"]), 1)
        item.endpoint = "different-host"
        ledger.record(item)
        self.assertEqual(len(ledger.snapshot()["alerts"]), 1)

    def test_every_windows_rule(self):
        batches = {key: [process(*args)] for key, args in PROCESS_CASES.items()}
        batches.update({
            "run-key": [event("registry","Startup registry","Modified",key=r"HKCU\Software\Run",value="Test")],
            "startup-file": [event("file","Sysmon","Created",TargetFilename=r"C:\Startup\test.lnk")],
            "uac-change": [event("registry","Sysmon","Value set",TargetObject=r"HKLM\Policies\System\EnableLUA")],
            "admin-group": [auth(4732,TargetSid="S-1-5-32-544")],
            "task-record": [auth(4698)],
            "service-record": [auth(4697)],
            "rdp-session": [auth(4624,LogonType="10")],
            "ps-egress": [connection(443,"pwsh.exe")],
            "rdp-public": [connection(3389)],
            "dns-burst": [event("dns","Sysmon","Query",ProcessGuid="guid",QueryName=f"{i}.invalid")
                          for i in range(50)],
            "port-burst": [connection(5000+i) for i in range(12)],
            "file-burst": [file_write(i) for i in range(20)],
            "failure-burst": [auth(4625) for _ in range(5)],
            "success-after-failures": [auth(4625) for _ in range(5)] + [auth(4624)],
            "privileged-session": [auth(4624,LogonType="10",TargetLogonId="0x1"),
                                   auth(4672,SubjectLogonId="0x1")],
        })
        self.assertEqual(set(batches), set(RULES))
        self.assertGreaterEqual(len(RULES),30)
        for index, (key, batch) in enumerate(batches.items()):
            with self.subTest(rule=key):
                for offset, row in enumerate(batch):
                    row["ts"] += index * 500 + offset * 0.1
                _, found = self.store.save_batch(batch)
                alert, = [a for a in found if a["rule_id"] == key]
                self.assertEqual(len(self.store.evidence(alert["id"])), len(batch))
                self.assertTrue(alert["technique"] and alert["tactic"])
                negative = [dict(row, details={"name":"normal.exe"}, ts=row["ts"]+350) for row in batch]
                self.assertEqual(self.store.save_batch(negative)[1], [])

    def test_session_scope_and_order(self):
        batch = [auth(4624)] + [auth(4625) for _ in range(5)] + [auth(4624,"other")]
        self.store.save(batch)
        self.assertEqual([a["rule_id"] for a in self.store.alerts()], ["failure-burst"])
        reopened = Store(self.path)
        reopened.save([auth(4624),auth(4624)])
        self.assertEqual(len(reopened.alerts()), 2)
        self.assertEqual(len(reopened.alerts()[0]["evidence"]), 6)

    def test_partial_selectors_and_duplicate_sources(self):
        partial = [process("pwsh"), process("notepad", " -WindowStyle Hidden"),
                   process("net", " user example"), process("net", " /add"),
                   auth(4732, TargetSid="S-1-5-32-545")]
        self.assertEqual(self.store.save_batch(partial)[1], [])
        sysmon = event("process", "Sysmon", "Created", Image=r"C:\Windows\whoami.exe")
        observed = process("whoami")
        self.store.save([observed, sysmon, dict(observed, action="Exited")])
        self.assertEqual(len(self.store.alerts()), 1)
        self.store.save([dict(observed, ts=1004)])
        self.assertEqual(len(self.store.alerts()), 2)

    def test_correlated_allowlist_and_time_window(self):
        self.store.save([auth(4625) for _ in range(4)])
        number = self.store.allow("owner", "failure-burst", "Account", "Alice", "test")
        self.store.save([auth(4625) for _ in range(6)])
        self.assertFalse(self.store.alerts())
        self.store.remove_exception("owner", number)
        self.store.save([auth(4625)])
        self.assertFalse(self.store.alerts())
        self.store.save([dict(auth(4624), ts=1301)])
        self.assertFalse(self.store.alerts())
        self.store.save([dict(auth(4625),ts=1400) for _ in range(12)])
        self.assertEqual(len(self.store.alerts()),1)
        self.store.clean()
        self.assertFalse(self.store.alerts())

    def test_rollback_discards_pending_hits(self):
        with self.assertRaises(KeyError):
            self.store.save([auth(4625), auth(4625), {}])
        self.store.save([auth(4625) for _ in range(3)])
        self.assertFalse(self.store.alerts())

    def test_distinct_and_expiry(self):
        self.store.save([file_write(1) for _ in range(30)])
        self.store.save([dict(file_write(i),ts=1020) for i in range(19)])
        self.assertEqual(self.store.alerts(), [])
        self.store.save([dict(file_write(20),ts=1035)])
        self.assertEqual(len(self.store.alerts()), 1)

    def test_exact_allowlist_and_rollback(self):
        item = process("whoami")
        number = self.store.allow("operator","identity","Image",r"C:\WINDOWS\WHOAMI.EXE","expected")
        self.assertEqual(self.store.save_batch([item])[1], [])
        other = process("whoami")
        other["details"]["path"] = r"C:\Other\whoami.exe"
        with self.assertRaises(KeyError):
            self.store.save_batch([other, {}])
        self.assertEqual(self.store.alerts(), [])
        self.assertEqual(len(self.store.save_batch([other])[1]),1)
        self.assertTrue(self.store.remove_exception("operator",number))
        self.assertEqual(len(self.store.save_batch([dict(item, ts=1010)])[1]),1)
        self.assertEqual(len(self.store.history()),3)

    def test_no_closed_connections_or_pid_reuse(self):
        self.store.save([dict(connection(3389),action="Closed")])
        batch = [connection(i+1) for i in range(15)]
        for i,item in enumerate(batch):
            item["details"]["started"] = i+1
        self.assertEqual(self.store.save_batch(batch)[1],[])

    def test_reject_invalid_rules(self):
        with self.assertRaises(ValueError):
            Rule(dict(id="test",logsource=dict(product="windows",category="auth"),
                      level="high",title="test",tags=["attack.discovery","attack.t1033"],
                      detection={"condition":"selection","selection":{"Bogus":"bad"}}))
