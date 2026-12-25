"""Offline analytics, permission checks and non-registering service lifecycle tests."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

import test_windows as core
from vigil_windows.behavior import Behavior, IsolationForest, STEP, WARMUP, adjustment, measure
from vigil_windows.storage import Store


def metrics(start, cpu=10, ram=35, disk=51):
    return [dict(ts=start+i,category="metrics",source="System",action="Sample",pid=None,
                 details=dict(cpu=cpu,ram=ram,disk=disk)) for i in range(0,STEP,2)]


def fill(store, model, start):
    store.save([row for i in range(WARMUP) for row in metrics(start+STEP*i,10+i%4)])
    for i in range(WARMUP):
        model.record(start+i*STEP)
    return start+STEP*WARMUP


class BehaviorTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = Store(self.folder/"vigil.db")
        self.model = Behavior(self.store)
        self.start = int(time.time()//STEP)*STEP-600

    def test_path_normalization_and_extreme(self):
        self.assertEqual(adjustment(1),0.)
        self.assertEqual(adjustment(2),1.)
        rows=[[i%4,2,10+i%3,50,50] for i in range(100)]
        rows.append([40,2,10,50,50])
        forest=IsolationForest(rows)
        extreme=[60,2,10,50,50]
        self.assertGreater(forest.score(extreme),forest.score([2,2,11,50,50]))
        self.assertEqual(forest.score(extreme),IsolationForest(rows).score(extreme))

    def test_flat_baseline_and_large_increase(self):
        forest=IsolationForest([[0,0,10,35,51]]*WARMUP)
        self.assertAlmostEqual(forest.score([0,0,10,35,51]),.5)
        self.assertIsNone(forest.classify([0,0,10,35,51])["method"])
        for i in range(5):
            x=[0,0,10,35,51]
            x[i]=100
            event=forest.classify(x)
            self.assertEqual(event["reasons"],[i])
            self.assertEqual(event["method"],"Large increase above median")

    def test_window_boundaries_and_single_source(self):
        start=self.start
        proc=dict(core.sample(start+2),source="Processes")
        connection=dict(proc,category="network",source="Connections",action="Observed",
                        details={"remote":"192.0.2.1:443"})
        self.store.save(metrics(start)+[proc,dict(proc,ts=start+10),dict(proc,source="WMI start"),
                         dict(proc,action="Running"),connection,
                         dict(connection,details={"remote":"192.0.2.2:80","startup":True}),
                         dict(connection,details={"remote":""})])
        with self.store.connect() as db:
            self.assertEqual(measure(db,start),([1,1,10,35,51],5))
        result=self.model.record(start)
        self.assertEqual(result["state"],"Learning")
        self.assertEqual(self.model.record(start),result)
        self.assertEqual(self.model.summary()["samples"],1)

    def test_flags_are_advisory_and_persisted(self):
        start=fill(self.store,self.model,self.start)
        self.store.save(metrics(start,95))
        flag=self.model.record(start)
        self.assertEqual(flag["samples"],WARMUP)
        self.assertEqual(flag["state"],"Flagged")
        self.assertEqual(flag["reasons"],[2])
        self.assertEqual(self.store.alerts(),[])
        with self.store.connect() as db:
            self.assertFalse(db.execute("SELECT 1 FROM jobs").fetchone())
        reopened=Behavior(Store(self.store.path))
        self.assertEqual(reopened.summary()["samples"],WARMUP)
        reopened.review(start,"owner")
        self.assertEqual(reopened.summary()["flagged"][0]["reviewer"],"owner")
        with self.assertRaises(ValueError):
            reopened.review(start,"owner")
        reopened.reset("owner")
        self.assertEqual(self.model.summary()["samples"],0)
        self.assertTrue(self.store.history())
        self.assertIn("behavior.reset",{a["action"] for a in self.store.actions(10)})

    def test_no_future_leakage(self):
        self.store.save(metrics(self.start))
        fill(self.store,self.model,self.start+100)
        self.assertIsNone(self.model.record(self.start)["score"])

    def test_incomplete_deferred_and_dropped(self):
        start=self.start
        self.model.next_start=start
        self.assertIsNone(self.model.tick({},start+9))
        self.assertIsNone(self.model.tick({"buffered":1},start+12))
        self.assertEqual(self.model.tick({},start+12)["state"],"Incomplete")
        self.store.save(metrics(start+10)+metrics(start+20))
        snapshot=dict(lost=1,sources={k:{"state":"active"} for k in ("Processes","Connections","System")})
        self.assertEqual(self.model.tick(snapshot,start+22)["state"],"Incomplete")
        self.assertEqual(self.model.tick(snapshot,start+32)["state"],"Learning")
        self.assertEqual(self.model.summary()["samples"],1)

    def test_retention_prunes_observations(self):
        self.model.record(100)
        self.store.clean()
        self.assertFalse(self.model.summary()["recent"])


@unittest.skipUnless(core.WINDOWS_READY,"Windows runtime required")
class LocalAccess(unittest.TestCase):
    base=core.ApiTest.base
    setUp=core.ApiTest.setUp
    login=core.ApiTest.login

    def test_behavior_rbac(self):
        self.assertEqual(self.client.get("/api/behavior").status_code,401)
        self.login()
        self.assertEqual(self.client.get("/api/behavior").json()["warmup"],WARMUP)
        self.assertEqual(self.client.post("/api/behavior/reset",json={}).status_code,200)
        self.accounts.create("owner","viewer",self.password,"analyst")
        self.login("viewer")
        for path in ("reset","123/review"):
            self.assertEqual(self.client.post("/api/behavior/"+path,json={}).status_code,403)

    def test_websocket_reset_and_revocation(self):
        self.login()
        with self.client.websocket_connect("ws://127.0.0.1:8787/ws?view=behavior",
                                           headers={"origin":self.base}) as ws:
            self.assertEqual(ws.receive_json()["type"],"heartbeat")
            self.client.post("/api/behavior/reset",json={})
            for _ in range(5):
                packet=ws.receive_json()
                if packet["type"]=="behavior":
                    break
            self.assertEqual(packet["type"],"behavior")
            from starlette.websockets import WebSocketDisconnect
            self.client.post("/api/logout",json={})
            with self.assertRaises(WebSocketDisconnect):
                for _ in range(4):
                    ws.receive_json()

    def test_session_limit_and_revoke(self):
        tokens=[self.accounts.login("owner",self.password) for _ in range(8)]
        self.login()
        self.assertIsNone(self.accounts.resolve(tokens[0]))
        self.assertEqual(self.client.post("/api/sessions/revoke",json={}).json()["removed"],7)
        self.assertIsNone(self.accounts.resolve(tokens[-1]))
        self.assertEqual(self.client.get("/api/me").status_code,200)

    def test_failures_persist_per_user(self):
        for _ in range(8):
            self.accounts.login("owner",secrets.token_urlsafe(24))
        restarted=core.Accounts(self.store)
        self.assertIsNone(restarted.login("owner",self.password))
        restarted.create("owner","viewer",self.password,"analyst")
        self.assertTrue(restarted.login("viewer",self.password))

    def test_local_origin_and_headers(self):
        self.login()
        result=self.client.get("/api/behavior")
        self.assertEqual(result.headers["cross-origin-resource-policy"],"same-origin")
        self.assertIn("microphone=()",result.headers["permissions-policy"])
        self.assertEqual(self.client.get("/api/behavior",headers={"Sec-Fetch-Site":"cross-site"}).status_code,403)
        self.assertEqual(self.client.post("/api/behavior/reset",content="{}",headers={
            "content-type":"text/plain"}).status_code,415)
        self.assertEqual(self.client.post("/api/behavior/reset",json={"x":"x"*8192}).status_code,413)


@unittest.skipUnless(core.WINDOWS_READY,"Windows runtime required")
class ServiceTests(unittest.TestCase):
    def test_background_host_isolated(self):
        from vigil_windows import response
        with tempfile.TemporaryDirectory() as home:
            store=Store(Path(home)/"test.db")
            source=core.TestSource()
            source.service=True
            secret=secrets.token_urlsafe(24)
            core.Accounts(store).create(None,"owner",secret,"admin")
            response.configure(store,"owner","Automatic")
            with core.TestClient(core.create_app(store,source,8788),base_url="http://127.0.0.1:8788") as c:
                self.assertTrue(c.get("/health").json()["service"])
                c.post("/api/login",json={"name":"owner","password":secret})
                self.assertIn("vigil_local_service",c.cookies)
                self.assertTrue(c.get("/api/me").json()["service"])
                self.assertEqual(c.get("/api/responses").json()["mode"],"Monitor")
                self.assertEqual(c.put("/api/responses/mode",json={"mode":"Automatic"}).status_code,403)
                self.assertTrue(source.running)
            self.assertFalse(source.running)

    def test_service_stop_signal_and_status_order(self):
        from vigil_windows.eventlog import redact
        self.assertNotIn("sensitive",redact('cmd --access_token=sensitive --client-secret "sensitive data"'))
        from vigil_windows import service
        host=object.__new__(service.VigilService)
        host.ReportServiceStatus=Mock()
        server=Mock(should_exit=False)
        def run(folder,port,browser,ready):
            self.assertEqual(port,8788)
            self.assertFalse(browser)
            ready(server)
            host.SvcStop()
        host.serve=run
        host.SvcRun()
        self.assertTrue(server.should_exit)
        self.assertEqual([c.args[0] for c in host.ReportServiceStatus.call_args_list][:3],
            [service.scm.SERVICE_START_PENDING,service.scm.SERVICE_RUNNING,service.scm.SERVICE_STOP_PENDING])

    def test_registration_plan_and_rollback(self):
        from vigil_windows import service
        with tempfile.TemporaryDirectory() as td, patch.object(service,"require_installed"), \
                patch.object(service,"data_path",return_value=Path(td)), \
                patch.object(service,"secure_directory") as secure, \
                patch("builtins.print"), patch.object(service,"scm") as manager, \
                patch.object(service.win32serviceutil,"WaitForServiceStatus") as wait:
            # No system registration: the service manager is replaced in full.
            manager.SC_MANAGER_CONNECT=service.win32serviceutil.win32service.SC_MANAGER_CONNECT
            manager.SC_MANAGER_CREATE_SERVICE=service.win32serviceutil.win32service.SC_MANAGER_CREATE_SERVICE
            service.install(Mock())
            args=manager.CreateService.call_args.args
            self.assertEqual(args[1],"VigilEndpoint")
            self.assertIn('" --service',args[7])
            self.assertEqual(args[-2],r"NT AUTHORITY\LocalService")
            secure.assert_called_once()
            wait.assert_called_once()
            manager.StartService.assert_called_once()
            manager.DeleteService.assert_not_called()
            with self.assertRaises(ValueError):
                service.install(Mock(side_effect=ValueError("setup cancelled")))
            manager.DeleteService.assert_called_once()
            manager.StartService.assert_called_once()

    def test_service_server_starts_and_stops_on_loopback(self):
        import socket
        from run_windows import serve
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            store=Store(folder/"vigil.db")
            core.Accounts(store).create(None,"owner",secrets.token_urlsafe(24),"admin")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            source=core.TestSource()
            source.service=True
            started=[]
            def ready(server):
                self.assertTrue(source.running)
                self.assertEqual(server.config.host,"127.0.0.1")
                started.append(server.started)
                server.should_exit=True
            with patch("vigil_windows.agent.Agent",return_value=source):
                serve(folder,port,False,ready)
            self.assertEqual(started,[True])
            self.assertFalse(source.running)

    def test_unpacked_code_cannot_register(self):
        from vigil_windows import service
        with patch.object(service.scm,"CreateService") as create:
            with self.assertRaises(SystemExit):
                service.install(Mock())
            create.assert_not_called()
