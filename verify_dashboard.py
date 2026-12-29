"""Optional Edge check of the actual console with isolated test records."""
import secrets
import socket
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import expect, sync_playwright

from test_windows import TestSource, sample
from vigil_windows.app import create_app
from vigil_windows.auth import Accounts
from vigil_windows.storage import Store


def verify(page, url, password, source):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(url)
    page.fill("#login [name=name]", "reviewer")
    page.fill("#login [name=password]", password)
    page.click("#login button")
    expect(page.locator("#chart svg")).to_be_visible()
    expect(page.locator("#manage")).to_be_hidden()
    expect(page.locator("#stamp")).not_to_have_text("Invalid Date")
    page.click("#riskInfo")
    expect(page.locator("#drawer")).to_contain_text("Repeated hits on a rule count once")
    page.keyboard.press("Escape")
    page.keyboard.press("Control+k")
    page.fill("#findPage", "audit")
    expect(page.locator("#matches [data-go=audit]")).to_have_count(0)
    page.fill("#findPage", "process")
    page.keyboard.press("Enter")
    expect(page.locator("#tabletitle")).to_have_text("Process tree")
    page.click('[data-view="overview"]')
    expect(page.locator("#chart svg")).to_be_visible()
    page.locator("#chart").press("Home")
    expect(page.locator("#tip")).to_be_visible()
    page.locator("#chart").press("ArrowRight")
    page.locator("#chart").press("Enter")
    expect(page.locator("#filters")).to_be_visible()
    expect(page.locator("#tabletitle")).to_have_text("Endpoint events")
    page.click('[data-view="overview"]')
    page.click('[data-span="300"]')
    expect(page.locator("#legend")).to_contain_text("5s intervals")
    page.click("#theme")
    expect(page.locator("html")).to_have_class("light")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.click("#menu")
    page.click('[data-view="processes"]')
    page.set_viewport_size({"width": 1320, "height": 840})
    rows = page.locator("#records tbody tr")
    expect(rows).to_have_count(3)
    page.click("#collapse")
    # The orphan's parent PID now belongs to another process generation.
    expect(rows).to_have_count(2)
    page.click(".branch")
    expect(rows).to_have_count(3)
    page.fill("#search", "child.exe")
    expect(rows).to_have_count(2)
    rows.last.click()
    page.click('#quick button:has-text("View sockets")')
    expect(page.locator(".node.n1")).to_be_visible()
    expect(rows).to_have_count(1)
    page.click(".node.n1")
    expect(page.locator("#filters")).to_contain_text("192.0.2.1:443")
    page.click("#filters button")
    expect(rows).to_have_count(2)
    page.select_option("#protocol", "UDP")
    expect(page.locator("#map .empty")).to_be_visible()

    page.click('[data-view="changes"]')
    expect(page.locator("#connection")).to_have_text("Live")
    source.events.put(dict(sample(time.time()), source="Folders", category="file",
                           action="Created", details={"path": "example.txt"}))
    expect(rows).to_have_count(1)
    page.click("#pause")
    source.events.put(dict(sample(time.time()), category="registry", source="Startup registry",
                           action="Modified", details={"key": "Run", "value": "example"}))
    source.events.put(dict(sample(time.time()), details={"name": "whoami.exe"}))
    expect(page.locator("#message")).to_contain_text("Alert")
    expect(rows).to_have_count(1)
    page.click("#pause")
    expect(rows).to_have_count(2)
    page.select_option("#category", "registry")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Run")
    page.click('[data-view="events"]')
    page.select_option("#level", "low")
    expect(rows).to_have_count(1)
    rows.first.click()
    expect(page.locator("#drawer")).to_contain_text("whoami.exe")
    page.click("#drawer [data-close]")
    page.click('[data-view="overview"]')
    page.click("#peak")
    expect(page.locator("#filters")).to_be_visible()
    expect(page.locator("#records tbody tr").first).to_be_visible()
    page.click('[data-view="overview"]')
    page.click('#distribution [data-level="low"]')
    expect(page.locator("#level")).to_have_value("low")
    page.click('[data-view="overview"]')
    page.click(".alertline")
    expect(page.locator("#evidence details")).to_have_count(1)
    expect(page.locator("#allow")).to_be_hidden()
    page.click("#drawer [data-close]")
    page.click("#logout")
    expect(page.locator("#login")).to_be_visible()
    assert not errors, errors



def verify_operations(page, password):
    """Use only the controlled events from verify(). No real response is approved."""
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.fill("#login [name=name]", "owner")
    page.fill("#login [name=password]", password)
    page.click("#login button")
    page.click('[data-view="behavior"]')
    expect(page.locator(".baseline")).to_contain_text("Ready")
    page.select_option("#metric","2")
    page.click(".flag")
    expect(page.locator("#sheet")).to_contain_text("CPU")
    page.click('[data-op="windowEvents"]')
    expect(page.locator("#records tbody tr")).to_have_count(5)
    page.click('[data-view="behavior"]')
    page.click(".flag")
    page.click('[data-op="reviewWindow"]')
    expect(page.locator(".flag")).to_contain_text("Reviewed")
    page.click('[data-op="resetModel"]')
    page.click("#confirmAction .primary")
    expect(page.locator(".baseline")).to_contain_text("Learning")
    page.click('[data-view="incidents"]')
    page.click('[data-op="case"]')
    expect(page.locator(".moment")).to_have_count(2)
    page.select_option("#caseStatus", "Investigating")
    page.fill("#caseNote", "Browser verification")
    page.click("#caseForm button")
    expect(page.locator(".moment")).to_have_count(3)
    with page.expect_download() as download:
        page.click('.exports a:has-text("PDF")')
    assert download.value.suggested_filename.endswith(".pdf")
    page.click("#inspect [data-close]")
    page.click('[data-view="rules"]')
    expect(page.locator("#ruleList tbody tr")).to_have_count(36)
    page.click(".tile")
    expect(page.locator(".tile.selected")).to_be_visible()
    page.click('[data-op="new"]')
    page.click('[data-op="test"]')
    expect(page.locator("#testResult")).to_contain_text("1 match")
    page.click("#editor button.primary")
    page.click('[data-op="toggle"][data-key="custom-powershell"]')
    page.click("#confirmAction .primary")
    expect(page.locator('[data-op="toggle"][data-key="custom-powershell"]')).to_have_text("Enabled")
    page.click('[data-view="intel"]')
    page.fill("#indicator","127.0.0.1")
    page.click("#lookup button")
    expect(page.locator("#findings")).to_contain_text("Loopback")
    page.click('[data-view="settings"]')
    expect(page.locator(".provider")).to_have_count(4)
    page.click("[data-view=response]")
    page.click('[data-key="Assisted"]')
    page.click("#confirmAction .primary")
    expect(page.locator('[data-key="Assisted"]')).to_have_attribute("aria-pressed","true")
    page.click('[data-view="incidents"]')
    page.click('[data-op="case"]')
    page.click('[data-op="request"]')
    page.click("#confirmAction .primary")
    page.click('[data-op="approve"]')
    expect(page.locator("#inspect")).to_contain_text("Desktop notification")
    page.click('#inspect [data-op="reject"]')
    page.click("#confirmAction .primary")
    expect(page.locator("#jobs")).to_contain_text("Rejected")
    page.click('[data-key="Monitor"]')
    page.click("#confirmAction .primary")
    expect(page.locator('[data-key="Monitor"]')).to_have_attribute("aria-pressed","true")
    page.click("#logout")
    expect(page.locator("#login")).to_be_visible()
    assert not errors, errors


def main():
    with tempfile.TemporaryDirectory() as temp, socket.socket() as listener:
        store = Store(Path(temp) / "vigil.db")
        from test_behavior import Behavior, fill, metrics
        model = Behavior(store)
        start = fill(store, model, int(time.time()//10)*10-500)
        store.save(metrics(start,cpu=95))
        model.record(start)
        password = secrets.token_urlsafe(24)
        accounts = Accounts(store)
        admin_password = secrets.token_urlsafe(24)
        accounts.create(None, "owner", admin_password, "admin")
        accounts.create("owner", "reviewer", password, "analyst")
        source = TestSource()
        source.processes = {
            1: dict(pid=1, name="parent.exe", started=10),
            2: dict(pid=2, name="child.exe", started=20, ppid=1, parent_started=10),
            3: dict(pid=3, name="orphan.exe", started=15, ppid=1, parent_started=5),
        }
        source.network = {
            1: dict(pid=2, started=20, name="child.exe", protocol="TCP", state="ESTABLISHED",
                    remote="192.0.2.1:443", scope="Local / reserved"),
            2: dict(pid=3, started=15, name="orphan.exe", protocol="UDP", state="NONE"),
        }
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        config = uvicorn.Config(create_app(store, source, port), log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(160):
                if server.started:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Local test server failed to start")
            with sync_playwright() as driver:
                browser = driver.chromium.launch(channel="msedge", headless=True)
                try:
                    page = browser.new_page()
                    page.set_default_timeout(10000)
                    verify(page, f"http://127.0.0.1:{port}", password, source)
                    verify_operations(page, admin_password)
                finally:
                    browser.close()
        finally:
            server.should_exit = True
            thread.join(10)
    print("Dashboard browser checks passed.")


if __name__ == "__main__":
    main()
