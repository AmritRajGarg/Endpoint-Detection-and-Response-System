"""Vigil investigation, enrichment and response regression tests. No external lookups."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import test_windows as core
from vigil_windows import investigations, policies, response
from vigil_windows.storage import Store

DRAFT = """title: Test application
id: custom-demo
level: medium
logsource: {product: windows, category: process}
tags: [attack.discovery, attack.t1033]
detection:
  selection: {Name: whoami.exe}
  condition: selection
"""


def launch(ts=None, **extra):
    return dict(core.sample(ts or time.time()), details=dict(name="whoami.exe", started=10, **extra))


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.store = Store(Path(self.folder) / "vigil.db")
        self.adapter = Mock()
        self.adapter.execute.return_value = "Delivered"
        self.worker = response.Worker(self.store, self.adapter)

    def configure(self, mode):
        response.configure(self.store, "owner", mode)
        policies.change(self.store,"owner","identity",True,"notify",expected_mode=mode)

    def test_case_workflow_and_evidence(self):
        s = self.store
        now=time.time()
        s.save([launch(now-12),launch(now-6)])
        case, = investigations.list_cases(s)["items"]
        detail = investigations.incident(s,case["id"])
        self.assertEqual([r["kind"] for r in detail["timeline"]],["Event","Alert"]*2)
        with self.assertRaises(ValueError):
            investigations.update_case(s,1,"owner",1,"Resolved","close")
        investigations.update_case(s,1,"owner",1,"Investigating","triage")
        with self.assertRaises(ValueError):
            investigations.update_case(s,1,"owner",1,"Resolved","stale")
        investigations.update_case(s,1,"owner",2,"False Positive","expected test")
        s.save([launch(now)])
        self.assertEqual(len(investigations.list_cases(s)["items"]),2)
        self.assertEqual(investigations.incident(s,1)["status"],"False Positive")

    def test_rule_replay_and_live_toggle(self):
        s=self.store
        replay=policies.replay(s,DRAFT,json.dumps(launch()))
        self.assertEqual(replay["matches"], [[1]])
        self.assertEqual(s.alerts(),[])
        policies.change(s,"owner","custom-demo",True,"off",source=DRAFT,create=True)
        policies.change(s,"owner","identity",False,"off")
        s.save([launch()])
        self.assertEqual(s.alerts()[0]["rule_id"],"custom-demo")
        s.allow("owner","custom-demo","Name","whoami.exe","expected")
        s.save([launch(time.time()+10)])
        self.assertEqual(len(s.alerts()),1)
        self.assertEqual(len(policies.replay(s,DRAFT,"")["matches"]),2)
        self.assertFalse(next(r["enabled"] for r in policies.catalog(Store(s.path)) if r["rule_id"]=="identity"))

    def test_schema_rejects_ambiguous_yaml(self):
        for text in (DRAFT+"id: repeated\n",DRAFT.replace("whoami.exe","'*'"),"a: &a [*a]",
                     "!!python/name:sys.exit","[]",DRAFT.replace("Name","Invalid")):
            with self.assertRaises(ValueError):
                policies.parse(text)

    def test_monitor_assisted_approval_and_reversal_guard(self):
        self.store.save([launch()])
        self.assertEqual(response.board(self.store)["items"],[])
        with self.assertRaises(ValueError):
            response.request(self.store,"owner",1,"notify")
        self.configure("Assisted")
        action = response.request(self.store,"owner",1,"notify")
        self.assertFalse(self.worker.tick())
        response.review(self.store,"owner",action,"approve")
        self.assertTrue(self.worker.tick())
        self.assertFalse(self.worker.tick())
        self.adapter.execute.assert_called_once()
        for verb in ("approve","undo"):
            with self.assertRaises(ValueError):
                response.review(self.store,"owner",action,verb)
        self.assertTrue(any(r["action"]=="response.completed" for r in self.store.actions(50)))

    def test_automatic_requires_assignment_and_rate_limits(self):
        s=self.store
        now=time.time()
        response.configure(s,"owner","Automatic")
        s.save([launch(now-20)])
        self.assertFalse(self.worker.tick())
        with self.assertRaises(ValueError):
            policies.change(s,"owner","identity",True,"notify",expected_mode="Assisted")
        self.configure("Automatic")
        s.save([launch(now-10),launch(now)])
        self.worker.tick()
        self.worker.tick()
        self.adapter.execute.assert_called_once()
        self.assertEqual([j["status"] for j in response.board(s)["items"]],["Skipped","Completed"])

    def test_restart_and_mode_change_fail_closed(self):
        self.configure("Assisted")
        now=time.time()
        self.store.save([launch(now-10), launch(now)])
        response.review(self.store,"owner",1,"approve")
        self.worker.recover()
        response.configure(self.store,"owner","Automatic")
        self.store.save([launch(now+10)])
        self.assertFalse(self.worker.tick())
        self.assertEqual({j["status"] for j in response.board(self.store)["items"]},{"Interrupted","Cancelled"})

    def test_timeline_excludes_reused_pid(self):
        now=time.time()
        self.store.save([launch(now), dict(core.sample(now+1),action="Exited",details={"started":10}),
                         dict(core.sample(now+2),action="Exited",details={"started":11})])
        events=investigations.incident(self.store,1)["timeline"]
        self.assertEqual([e["id"] for e in events if e["kind"]=="Context"],[2])

    def test_automatic_skips_initial_inventory(self):
        self.configure("Automatic")
        self.store.save([dict(launch(),action="Running")])
        self.assertEqual(response.board(self.store)["items"][0]["status"],"Skipped")
        self.assertFalse(self.worker.tick())
        self.adapter.execute.assert_not_called()

    def test_no_arbitrary_response_target(self):
        event=launch()
        for op in ("terminate","quarantine","block","arbitrary"):
            with self.assertRaises(ValueError):
                response.target_for(event, {"context":{"Remote":"127.0.0.1"}},op)


@unittest.skipUnless(core.WINDOWS_READY, "Requires the Windows dependencies")
class LocalWindowsTest(unittest.TestCase):
    def setUp(self):
        from vigil_windows.windows_actions import WindowsActions
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data=self.root/"db"
        self.store=Store(self.data/"vigil.db")
        self.adapter=WindowsActions(self.data,[self.root])

    def test_quarantine_restore_only_own_temp_file(self):
        f=self.root/"disposable.txt"
        f.write_text("Vigil temporary check")
        target=dict(path=str(f),observed=time.time())
        target.update(self.adapter.fingerprint(target))
        self.adapter.execute("quarantine",target,123)
        self.assertFalse(f.exists())
        self.adapter.execute("restore",target,123)
        self.assertEqual(f.read_text(),"Vigil temporary check")
        f.write_text("changed")
        with self.assertRaises(ValueError):
            self.adapter.execute("quarantine",target,124)
        self.assertTrue(f.exists())

    def test_windows_controls_without_system_changes(self):
        from vigil_windows import windows_actions as native
        from unittest.mock import MagicMock
        policy, rule=MagicMock(), MagicMock()
        with patch("win32com.client.Dispatch",side_effect=[policy,rule,policy]), \
             patch.object(native.ctypes.windll.shell32,"IsUserAnAdmin",return_value=True), \
             patch.object(native.subprocess,"run",return_value=Mock(returncode=0)) as run:
            self.adapter.execute("scan",{},1)
            self.assertIn("Start-MpScan -ScanType QuickScan",run.call_args.args[0][-1])
            self.adapter.execute("block",{"ip":"8.8.8.8"},2)
            policy.Rules.Add.assert_called_once_with(rule)
            self.assertEqual((rule.Direction,rule.Action,rule.RemoteAddresses),(2,0,"8.8.8.8"))
            policy.Rules.Item.return_value=rule
            self.adapter.execute("unblock",{"ip":"8.8.8.8"},2)
            policy.Rules.Remove.assert_called_once_with(rule.Name)
        with patch.object(native.win32gui,"Shell_NotifyIcon") as submit, patch.object(native.time,"sleep"):
            self.adapter.execute("notify",{"message":"isolated unit check"},3)
            self.assertEqual(submit.call_count,3)

    def test_cached_dns_and_private_lookup_are_local(self):
        from vigil_windows import intelligence as intel
        self.store.save([dict(core.sample(time.time()),category="dns",source="DNS cache",
                              details={"name":"Example.org.","answer":"192.0.2.1"})])
        with patch.object(intel,"remote") as remote:
            for value in ("example.org","192.0.2.1"):
                local=intel.inspect(self.store,"owner",value)["local"]
                self.assertEqual(local["DNS matches in latest 5000 records"],1)
            remote.assert_not_called()

    def test_terminate_only_spawned_child(self):
        import psutil
        child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(45)"],
                               creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            p=psutil.Process(child.pid)
            target=dict(path=p.exe(),started=p.create_time(),pid=p.pid)
            with self.assertRaises(ValueError):
                self.adapter.execute("terminate",dict(target,started=target["started"]-2),9)
            self.assertIsNone(child.poll())
            self.adapter.execute("terminate",target,10)
            child.wait(5)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(5)

    def test_local_yara_cache_and_key_protection(self):
        from vigil_windows import intelligence as intel
        intel.configure(self.store,"owner","yara",'rule marker { strings: $s = "local check" condition: $s }')
        f=self.root/"sample.txt"
        f.write_text("local check")
        result=intel.scan_path(self.store,"owner",f,None,[self.root])
        self.assertEqual(result["cached"]["YARA"]["result"]["rules"],["marker"])
        intel.configure(self.store,"owner","VirusTotal","temporary-unit-key")
        with self.store.connect() as db:
            self.assertNotIn(b"temporary-unit-key",db.execute(
                "SELECT value FROM configuration WHERE name='VirusTotal'").fetchone()[0])
        with patch.object(intel,"remote",return_value={"malicious":0}) as remote:
            for _ in range(2):
                intel.inspect(self.store,"owner",result["indicator"],"VirusTotal")
            remote.assert_called_once()
            with self.assertRaises(ValueError):
                intel.inspect(self.store,"owner","127.0.0.1","VirusTotal")

    def test_all_provider_parsers_offline(self):
        from vigil_windows import intelligence as intel
        import httpx
        payloads={"www.virustotal.com":{"data":{"attributes":{"last_analysis_stats":{
                  "malicious":1,"suspicious":0,"harmless":1,"undetected":2}}}},
                  "api.abuseipdb.com":{"data":{"abuseConfidenceScore":1}},
                  "mb-api.abuse.ch":{"query_status":"hash_not_found"},
                  "urlhaus-api.abuse.ch":{"query_status":"ok","url_count":1}}
        def lookup(request):
            self.assertNotIn("temporary-key",str(request.url))
            return httpx.Response(200,json=payloads[request.url.host])
        with httpx.Client(transport=httpx.MockTransport(lookup)) as c:
            for provider,kinds in intel.PROVIDERS.items():
                for kind in kinds:
                    self.assertTrue(intel.remote(c,provider,kind,"example","temporary-key"))


@unittest.skipUnless(core.WINDOWS_READY,"Requires the Windows dependencies")
class OperationsTest(unittest.TestCase):
    base=core.ApiTest.base
    setUp=core.ApiTest.setUp
    login=core.ApiTest.login

    def test_status_reports_and_permissions(self):
        self.login()
        self.store.save([launch(path="<script>")])
        self.assertEqual(self.client.get("/api/incidents").json()["items"][0]["total"],1)
        review=dict(revision=0,status="Investigating",note="<script>example</script>")
        r=self.client.patch("/api/incidents/1",json=review)
        self.assertEqual(r.status_code,200,r.text)
        for kind in ["json","pdf","html"]:
            export=self.client.get("/api/incidents/1/report/"+kind)
            self.assertEqual(export.status_code,200)
            self.assertIn("attachment",export.headers["content-disposition"])
            if kind=="html":
                self.assertNotIn("<script>",export.text)
            if kind=="pdf":
                self.assertTrue(export.content.startswith(b"%PDF"))
        self.accounts.create("owner","reader",self.password,"analyst")
        self.login("reader")
        for method,path,body in [("patch","incidents/1",review),("put","responses/mode",{"mode":"Automatic"}),
                                 ("post","intel",{"indicator":"example.org","provider":"VirusTotal"}),
                                 ("post","rules/test",{"source":DRAFT})]:
            self.assertEqual(getattr(self.client,method)("/api/"+path,json=body).status_code,403)

    def test_policy_and_queue_api(self):
        self.login()
        self.assertEqual(self.client.post("/api/rules/test",json={"source":DRAFT}).status_code,200)
        self.assertEqual(self.client.put("/api/responses/mode",json={"mode":"Assisted"}).status_code,200)
        r=self.client.put("/api/rules/identity",json={"enabled":True,"response":"notify","expected_mode":"Assisted"})
        self.assertEqual(r.status_code,200,r.text)
        self.store.save([launch()])
        self.assertEqual(self.client.get("/api/responses").json()["items"][0]["status"],"Pending")
        self.assertEqual(self.client.post("/api/responses/1/reject",json={}).status_code,200)
        self.assertEqual(self.client.post("/api/responses/1/approve",json={}).status_code,400)
