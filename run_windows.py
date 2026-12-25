"""Run with py -3 run_windows.py from the Vigil repository."""
import argparse
import getpass
import hashlib
import os
import socket
import subprocess
import sys
import threading
import time
import venv
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ENV = ROOT / ".venv-windows"


def prepare():
    python = ENV / "Scripts/python.exe"
    if not python.exists():
        print("Creating a private Python environment for Vigil...", flush=True)
        venv.create(ENV, with_pip=True)
    requirements = ROOT / "requirements-windows.txt"
    fingerprint = hashlib.sha256(requirements.read_bytes()).hexdigest()
    marker = ENV / ".vigil-dependencies"
    if not marker.exists() or marker.read_text() != fingerprint:
        print("Installing Windows dependencies...", flush=True)
        subprocess.run([str(python), "-m", "pip", "install", "--disable-pip-version-check",
                        "-r", str(requirements)], check=True)
        marker.write_text(fingerprint)
    if Path(sys.prefix).resolve() != ENV.resolve():
        # Windows delivers Ctrl+C to both processes. Let Uvicorn finish its final batch.
        child = subprocess.Popen([str(python), str(Path(__file__).resolve()), *sys.argv[1:]])
        try:
            code = child.wait()
        except KeyboardInterrupt:
            code = child.wait()
        raise SystemExit(code)


def setup(accounts):
    if accounts.users():
        return
    if not sys.stdin.isatty():
        raise SystemExit("Open PowerShell and run py -3 run_windows.py to create your account.")
    print("First launch · Create your local Vigil administrator.")
    while True:
        name = input("Username: ").strip()
        password = getpass.getpass("Password (12–256 characters): ")
        if password != getpass.getpass("Confirm password: "):
            print("Passwords differ. Please try again.")
            continue
        try:
            accounts.create(None, name, password, "admin")
        except ValueError as exc:
            print(exc)
            continue
        print("Local account created. Sign in with these credentials in your browser.")
        return


def serve(folder, port, browser, service_ready=None):
    import msvcrt
    import uvicorn
    from vigil_windows.agent import Agent
    from vigil_windows.app import create_app
    from vigil_windows.auth import Accounts
    from vigil_windows.storage import Store

    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "collector.lock").open("a+b") as lock, socket.socket() as listener:
        try:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise SystemExit("Vigil is already using this data directory.") from exc
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError as exc:
            raise SystemExit(f"Port {port} unavailable. Try --port 8788.") from exc
        store = Store(folder / "vigil.db")
        accounts = Accounts(store)
        if service_ready:
            if not accounts.users():
                raise RuntimeError("Service account setup is incomplete.")
        else:
            setup(accounts)
        agent = Agent(folder,service=bool(service_ready))
        app = create_app(store, agent, port)
        class LocalServer(uvicorn.Server):
            async def startup(self, sockets=None):
                await super().startup(sockets=sockets)
                if service_ready and self.started:
                    service_ready(self)

        server = LocalServer(uvicorn.Config(
            app, host="127.0.0.1", port=port, access_log=False, proxy_headers=False,
            ws_max_size=16384, ws_max_queue=4, timeout_graceful_shutdown=5,
            server_header=False,limit_concurrency=96,timeout_keep_alive=5))
        url = f"http://127.0.0.1:{port}/"

        def ready():
            while not server.started:
                time.sleep(0.1)
            print(f"Vigil is live at {url} · Press Ctrl+C here to stop.", flush=True)
            if browser:
                webbrowser.open(url)

        if not service_ready:
            threading.Thread(target=ready, daemon=True).start()
        server.run(sockets=[listener])


def main():
    if sys.platform != "win32" or sys.version_info < (3, 11):
        raise SystemExit("Vigil Windows requires Windows and Python 3.11 or later.")
    parser = argparse.ArgumentParser(description="Vigil Windows live telemetry")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--no-browser", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--install-service", action="store_true", help="Set up the optional machine monitor")
    mode.add_argument("--remove-service", action="store_true", help="Unregister the machine monitor")
    mode.add_argument("--service", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--data-dir", type=Path,
                        default=Path(os.environ.get("LOCALAPPDATA",Path.home()/"AppData"/"Local")) / "Vigil")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    if args.service or args.install_service or args.remove_service:
        if not getattr(sys,"frozen",False):
            raise SystemExit("Use the MSI installation to manage the background service.")
        from vigil_windows import service
        if args.service:
            return service.dispatch(serve)
        if args.install_service:
            return service.install(setup)
        return service.remove()
    if not getattr(sys,"frozen",False):
        prepare()
    serve(args.data_dir.resolve(), args.port, not args.no_browser)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Vigil stopped.")
