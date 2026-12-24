"""Read-only Windows sensors. Each source has an isolated failure boundary."""
import ctypes
import hashlib
import json
import os
import queue
import socket
import subprocess
import threading
import time
import winreg
from pathlib import Path

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from win32com.shell import shell, shellcon

from .eventlog import CHANNELS, listen, process_trace, redact
from .files import Images
from .analytics import NetworkContext


class FolderEvents(FileSystemEventHandler):
    def __init__(self, agent):
        self.agent = agent

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in {"created", "deleted", "modified", "moved"}:
            return
        if Path(event.src_path).is_relative_to(self.agent.data_dir):
            return
        self.agent.emit("Folders", "file", event.event_type.title(),
                        path=event.src_path, destination=event.dest_path or None)


def startup_values():
    result = {}
    denied = 0
    for root, name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for suffix in ("Run", "RunOnce", r"Policies\Explorer\Run"):
            path = "Software\\Microsoft\\Windows\\CurrentVersion\\" + suffix
            for view, arch in ((winreg.KEY_WOW64_64KEY, "64"), (winreg.KEY_WOW64_32KEY, "32")):
                if name == "HKCU" and arch == "32":
                    continue  # These user keys share a view.
                try:
                    with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as key:
                        for index in range(winreg.QueryInfoKey(key)[1]):
                            value, data, kind = winreg.EnumValue(key, index)
                            raw = repr((data, kind)).encode("utf8", errors="replace")
                            result[(name, path, arch, value)] = hashlib.sha256(raw).hexdigest()
                except FileNotFoundError:
                    continue
                except PermissionError:
                    denied += 1
    return result, denied


def network_address(endpoint):
    if not endpoint:
        return None
    address = endpoint.ip
    if ":" in address:
        return f"[{address}]:{endpoint.port}"
    return f"{address}:{endpoint.port}"


class Agent:
    def __init__(self, data_dir, service=False):
        self.service = service
        self.data_dir = Path(data_dir).resolve()
        self.host = socket.gethostname()
        self.admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        self.stop = threading.Event()
        self.events = queue.Queue(maxsize=16384)
        self.lock = threading.Lock()
        self.sources = {}
        self.threads = []
        self.metrics = {}
        self.processes = {}
        self.network = {}
        self.registry = None
        self.cache = None
        self.ip_context = NetworkContext(self.data_dir)
        self.network_initial = True
        self.images = Images(self)
        self.drops = 0

    def health(self, source, state, detail):
        with self.lock:
            entry = self.sources.setdefault(source, {"events": 0, "lost": 0})
            entry.update(state=state, detail=detail, checked=time.time())

    def lost(self, source):
        with self.lock:
            self.drops += 1
            self.sources[source]["lost"] += 1

    def emit(self, source, category, action, pid=None, **details):
        now = time.time()
        try:
            self.events.put_nowait(dict(source=source, category=category, action=action,
                                        pid=pid, ts=now, details=details))
        except queue.Full:
            self.lost(source)
            return
        with self.lock:
            self.sources[source]["events"] += 1
            self.sources[source]["last"] = now

    def snapshot(self):
        with self.lock:
            return dict(host=self.host, admin=self.admin, metrics=self.metrics,
                        processes=len(self.processes), connections=len(self.network),
                        sources={key: value.copy() for key, value in self.sources.items()},
                        lost=self.drops, buffered=self.events.qsize(), ts=time.time())

    def launch(self, source, function, interval):
        self.health(source, "starting", "Initializing")

        def supervise():
            while not self.stop.is_set():
                delay = interval
                try:
                    function()
                except (PermissionError, psutil.AccessDenied):
                    self.health(source, "denied", "Access denied by Windows")
                    delay = 15
                except Exception as exc:
                    code = getattr(exc, "winerror", None)
                    reason = type(exc).__name__ + (f" ({code})" if code else "")
                    self.health(source, "degraded", reason + " · retrying")
                    delay = 10
                self.stop.wait(delay)

        thread = threading.Thread(target=supervise, name=source, daemon=True)
        self.threads.append(thread)
        thread.start()

    def start(self):
        self.launch("Executable inspection", self.images.run, 1)
        self.launch("Processes", self.scan_processes, 0.5)
        for action in ("Start", "Stop"):
            self.launch("WMI " + action.lower(), lambda kind=action: process_trace(self, kind), 60)
        self.launch("System", self.scan_metrics, 1)
        self.launch("Connections", self.scan_network, 1)
        self.launch("Startup registry", self.scan_registry, 2)
        if self.service:
            self.health("Folders","disabled","Service session has no interactive Desktop or Downloads")
        else:
            self.launch("Folders", self.watch_folders, 2)
        self.launch("DNS cache", self.scan_dns, 15)
        for source in CHANNELS:
            self.launch(source, lambda name=source: listen(self, name), 3)

    def close(self):
        self.stop.set()
        deadline = time.monotonic() + 3
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))

    def scan_metrics(self):
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
        metrics = dict(cpu=psutil.cpu_percent(interval=0.25), ram=memory.percent,
                       disk=disk.percent, ram_bytes=memory.total, disk_bytes=disk.total,
                       disk_free=disk.free, ram_available=memory.available)
        self.metrics = metrics
        self.health("System", "active", "CPU, physical memory and system volume")
        self.emit("System", "metrics", "Sample", **metrics)

    def scan_processes(self):
        previous = self.processes
        current = {}
        denied = 0
        psutil.process_iter.cache_clear()
        for proc in psutil.process_iter(["pid", "ppid", "create_time", "name"]):
            info = proc.info
            pid, started = proc.pid, info["create_time"]
            old = previous.get(pid)
            if old and old["started"] == started and old["name"] == info["name"]:
                item = old.copy()
            else:
                try:
                    metadata = proc.as_dict(attrs=["exe", "username", "cmdline"], ad_value=None)
                except psutil.NoSuchProcess:
                    continue
                command = metadata["cmdline"]
                item = dict(pid=pid, ppid=info["ppid"], started=started, name=info["name"],
                            path=metadata["exe"], user=metadata["username"],
                            command=redact(subprocess.list2cmdline(command)) if command else None)
            if not item["path"] or not item["command"]:
                denied += 1
            item.pop("sha256", None)
            item.update(self.images.request(item["path"]))
            current[pid] = item
        for pid, item in current.items():
            parent = current.get(item["ppid"])
            if parent and parent["started"] and item["started"] and parent["started"] <= item["started"]:
                item["parent"] = parent["name"]
                item["parent_started"] = parent["started"]
            else:
                item["parent"] = item["parent_started"] = None
            if pid not in previous or previous[pid]["started"] != item["started"]:
                self.emit("Processes", "process", "Started" if previous else "Running", **item)
        for pid, old in previous.items():
            if pid not in current or current[pid]["started"] != old["started"]:
                self.emit("Processes", "process", "Exited", pid, name=old["name"], started=old["started"])
        self.processes = current
        self.health("Processes", "degraded" if denied else "active",
                    f"{len(current)} processes · {denied} with limited metadata")

    def scan_network(self):
        current = {}
        names = {}
        for name, answer, _ in sorted(self.cache or ()):
            names.setdefault(answer, []).append(name)
        for entry in psutil.net_connections(kind="inet"):
            protocol = "TCP" if entry.type == socket.SOCK_STREAM else "UDP"
            local, remote = network_address(entry.laddr), network_address(entry.raddr)
            proc = self.processes.get(entry.pid, {})
            identity = (protocol, local, remote, entry.pid, proc.get("started"))
            row = dict(protocol=protocol, local=local, remote=remote, state=entry.status,
                       pid=entry.pid, name=proc.get("name"), started=proc.get("started"),
                       Image=proc.get("path"))
            if entry.raddr:
                address = entry.raddr.ip
                scope, country, reputation = self.ip_context.lookup(address)
                row.update(remote_ip=address, port=entry.raddr.port, scope=scope,
                           dns_candidates=names.get(address, []), country=country or None,
                           reputation=reputation or None)
            current[identity] = row
            old = self.network.get(identity)
            if not old or row["state"] != old["state"]:
                self.emit("Connections", "network", "Observed" if not old else "State changed",
                          startup=self.network_initial, **row)
        for identity in self.network.keys() - current.keys():
            self.emit("Connections", "network", "Closed", **self.network[identity])
        self.network = current
        self.network_initial = False
        self.health("Connections", "active", "TCP and UDP · " + self.ip_context.status)

    def scan_registry(self):
        current, denied = startup_values()
        if self.registry is not None:
            for key in self.registry.keys() | current.keys():
                if current.get(key) == self.registry.get(key):
                    continue
                root, path, arch, value = key
                action = "Removed" if key not in current else "Modified" if key in self.registry else "Added"
                self.emit("Startup registry", "registry", action, key=root + "\\" + path,
                          value=value, view=arch, data_sha256=current.get(key))
        self.registry = current
        self.health("Startup registry", "degraded" if denied else "active",
                    f"Run, RunOnce, policy Run · {denied} inaccessible keys")

    def watch_folders(self):
        folders = [Path(shell.SHGetFolderPath(0, shellcon.CSIDL_DESKTOPDIRECTORY, None, 0)),
                   Path.home() / "Downloads"]
        observer = Observer()
        handler = FolderEvents(self)
        paths = [str(p) for p in folders if p.is_dir() and not str(p).startswith("\\\\")]
        if not paths:
            self.health("Folders", "missing", "No local Desktop or Downloads folder")
            self.stop.wait(30)
            return
        for path in paths:
            observer.schedule(handler, path, recursive=True)
        observer.start()
        try:
            self.health("Folders", "active" if len(paths) == 2 else "degraded", " · ".join(paths))
            while not self.stop.wait(1):
                if not observer.is_alive() or not all(t.is_alive() for t in observer.emitters):
                    raise RuntimeError("Directory watcher stopped")
        finally:
            observer.stop()
            observer.join(2)

    def scan_dns(self):
        # The cache cannot attribute an answer to a process or identify repeated requests.
        shell_path = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                  "$items=@(Get-DnsClientCache | Select-Object Entry,RecordName,Data,Type); "
                  "ConvertTo-Json -InputObject $items -Compress")
        result = subprocess.run([str(shell_path), "-NoProfile", "-NonInteractive", "-Command", script],
                                capture_output=True, timeout=12, check=True,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        entries = json.loads(result.stdout.decode("utf-8-sig"))
        current = set()
        for record in entries:
            name = record.get("Entry") or record.get("RecordName")
            if name:
                current.add((str(name), str(record.get("Data", ""))[:512], str(record.get("Type"))))
        for name, answer, kind in current - (self.cache or set()):
            self.emit("DNS cache", "dns", "Cached" if self.cache is None else "Cache entry added",
                      name=name, answer=answer, record_type=kind)
        self.cache = current
        self.health("DNS cache", "active", f"{len(current)} records · cache snapshots only")
