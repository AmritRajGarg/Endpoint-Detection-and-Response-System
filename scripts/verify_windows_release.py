"""Exercise the delivered artifacts without installing a product or registering a service."""
from pathlib import Path
import argparse
import hashlib
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

import httpx
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from vigil_windows.auth import Accounts
from vigil_windows.storage import Store


def manifest(folder):
    return {p.relative_to(folder).as_posix():hashlib.sha256(p.read_bytes()).digest()
            for p in folder.rglob("*") if p.is_file()}


def inspect_files(directory, scratch):
    checksums = {}
    for line in (directory/"SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        digest,name = line.split("  ")
        if Path(name).name!=name or hashlib.sha256((directory/name).read_bytes()).hexdigest()!=digest:
            raise ValueError("Release integrity check failed.")
        checksums[name]=digest
    portable, = [directory/n for n in checksums if n.endswith(".zip")]
    with zipfile.ZipFile(portable) as package:
        assert not package.testzip()
        assert all(not n.endswith((".db",".log",".sqlite",".env")) for n in package.namelist())
        package.extractall(scratch/"portable")
    bundle=scratch/"portable"/"Vigil"
    for path in (ROOT/"vigil_windows"/"ui").glob("*.*"):
        assert path.read_bytes()==(bundle/"_internal"/"vigil_windows"/"ui"/path.name).read_bytes(), path
    files=manifest(bundle)
    for name in checksums:
        if not name.endswith(".msi"):
            continue
        image=scratch/"msi"
        image.mkdir()
        # Administrative image extraction only. No /i, product registration or service startup.
        result=subprocess.run([str(Path(os.environ["SystemRoot"])/"System32/msiexec.exe"),
                               "/a",str(directory/name),"/qn","/norestart",f"TARGETDIR={image}",
                               "/l*v",str(scratch/"extract.log")],timeout=180)
        if result.returncode:
            raise RuntimeError(f"MSI extraction failed with code {result.returncode}")
        exe,=image.rglob("Vigil.exe")
        unpacked=manifest(exe.parent)
        if unpacked!=files:
            different=[n for n in files.keys()|unpacked.keys() if files.get(n)!=unpacked.get(n)]
            raise ValueError("MSI contents differ: "+str(different[:5]))
        print(f"MSI and portable bundle match ({len(files)} files).",flush=True)
    return bundle/"Vigil.exe"


def exercise(exe, folder, screenshot=None):
    secret=secrets.token_urlsafe(32)
    store=Store(folder/"vigil.db")
    Accounts(store).create(None,"verify",secret,"admin")
    with socket.socket() as binding:
        binding.bind(("127.0.0.1",0))
        port=binding.getsockname()[1]
    url=f"http://127.0.0.1:{port}"
    clean={k:v for k,v in os.environ.items() if not k.startswith("PYTHON")}
    with (folder/"launch.log").open("w") as output:
        proc=subprocess.Popen([str(exe),"--no-browser","--data-dir",str(folder),"--port",str(port)],
                              cwd=folder,env=clean,stdout=output,stderr=output,
                              creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            with httpx.Client(base_url=url,timeout=5,trust_env=False) as client:
                for _ in range(150):
                    if proc.poll() is not None:
                        raise RuntimeError("Packaged application exited during startup.")
                    try:
                        if client.get("/health").status_code==200:
                            break
                    except httpx.HTTPError:
                        time.sleep(.25)
                else:
                    raise RuntimeError("Startup timeout")
                assert client.get("/api/behavior").status_code==401
                assert client.post("/api/login",json={"name":"verify","password":secret}).status_code==200
                assert len(client.get("/api/rules").json())==36
                print("Packaged API and local sign-in passed.",flush=True)
                with sync_playwright() as driver:
                    browser=driver.chromium.launch(channel="msedge",headless=True)
                    try:
                        page=browser.new_page(viewport={"width":1400,"height":980})
                        errors=[]
                        page.on("pageerror",lambda e: errors.append(str(e)))
                        page.goto(url)
                        page.fill("#login [name=name]","verify")
                        page.fill("#login [name=password]",secret)
                        page.click("#login button")
                        page.wait_for_selector("#chart svg")
                        page.click("[data-view=behavior]")
                        page.wait_for_selector(".bars button",timeout=50000)
                        print("Received the first live behavior window.",flush=True)
                        expect(page.locator("#connection")).to_have_text("Live")
                        page.select_option("#metric","2")
                        page.wait_for_selector(".bars button:nth-child(2)",timeout=35000)
                        if screenshot:
                            page.screenshot(path=str(screenshot),mask=[page.locator("#machine"),
                                page.locator("#identity")],mask_color="#354158")
                        page.click(".bars button:last-child")
                        page.click("[data-op=windowEvents]")
                        page.wait_for_selector("#records tbody tr")
                        assert client.get("/api/processes").json()
                        assert client.get("/api/responses").json()["mode"]=="Monitor"
                        page.click("#logout")
                        page.wait_for_selector("#login")
                        assert not errors, errors
                        print("Packaged desktop, live windows, history links and sign-out passed.")
                    finally:
                        browser.close()
        finally:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                    proc.wait(12)
                except (OSError,subprocess.TimeoutExpired):
                    proc.terminate()
                    proc.wait(8)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--directory",type=Path,default=ROOT/"dist-windows")
    parser.add_argument("--screenshot",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        folder=Path(temp)
        execute=inspect_files(args.directory.resolve(),folder)
        exercise(execute,folder/"data",args.screenshot)
