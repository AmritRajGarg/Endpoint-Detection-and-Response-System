"""Offline verification of embedded Authenticode signatures for local executables."""
import ctypes
import hashlib
import os
import queue
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path


class TrustFile(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("path", wintypes.LPCWSTR),
        ("handle", wintypes.HANDLE), ("subject", ctypes.c_void_p)
    ]


class TrustData(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("policy", ctypes.c_void_p),
        ("callback", ctypes.c_void_p), ("ui", wintypes.DWORD),
        ("revocation", wintypes.DWORD), ("choice", wintypes.DWORD),
        ("file", ctypes.POINTER(TrustFile)), ("state", wintypes.DWORD),
        ("handle", wintypes.HANDLE), ("url", wintypes.LPCWSTR),
        ("flags", wintypes.DWORD), ("context", wintypes.DWORD),
        ("settings", ctypes.c_void_p)
    ]


def signature(path):
    verify = ctypes.WinDLL("wintrust.dll").WinVerifyTrust
    verify.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.POINTER(TrustData)]
    verify.restype = wintypes.LONG
    action = ctypes.create_string_buffer(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    file = TrustFile(ctypes.sizeof(TrustFile), path, None, None)
    # WTD_UI_NONE, WTD_CHOICE_FILE, WTD_CACHE_ONLY_URL_RETRIEVAL
    data = TrustData(size=ctypes.sizeof(TrustData), ui=2, choice=1,
                     file=ctypes.pointer(file), flags=0x1000)
    status = verify(None, action, ctypes.byref(data)) & 0xffffffff
    if status == 0:
        return "Verified"
    if status == 0x800B0100:
        return "No embedded signature"
    return f"Unverified (0x{status:08X})"


def inspect_image(path):
    image = Path(path)
    if not image.is_absolute() or len(image.drive) != 2:
        return {"signature": "Nonlocal path skipped"}
    resolved = image.resolve(strict=True)
    if len(resolved.drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(resolved.anchor) != 3:
        return {"signature": "Nonlocal path skipped"}
    before = resolved.stat()
    if before.st_size > 512 * 1024 * 1024:
        return {"signature": "Above 512 MiB inspection limit"}
    with resolved.open("rb") as handle:
        checksum = hashlib.file_digest(handle, "sha256").hexdigest()
    trust = signature(str(resolved))
    after = resolved.stat()
    if (before.st_mtime_ns, before.st_size, before.st_ino) != (
            after.st_mtime_ns, after.st_size, after.st_ino):
        return {"signature": "Changed during inspection"}
    return {"sha256": checksum, "signature": trust}


class Images:
    def __init__(self, agent):
        self.agent = agent
        self.jobs = queue.Queue(maxsize=1024)
        self.cache = {}
        self.recheck = {}
        self.lock = threading.Lock()

    def request(self, path):
        if not path:
            return {"signature": "Path inaccessible"}
        key = os.path.normcase(path)
        with self.lock:
            if key not in self.cache or time.monotonic() >= self.recheck.get(key, float("inf")):
                if self.jobs.full():
                    return {"signature": "Inspection backlog"}
                if len(self.cache) >= 4096:
                    oldest = next(iter(self.cache))
                    self.cache.pop(oldest)
                    self.recheck.pop(oldest, None)
                self.recheck.pop(key, None)
                self.cache.setdefault(key, {"signature": "Pending"})
                self.jobs.put_nowait(path)
            return self.cache[key]

    def run(self):
        self.agent.health("Executable inspection", "active", "Local files · embedded signatures")
        while not self.agent.stop.is_set():
            try:
                path = self.jobs.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                info = inspect_image(path)
            except (OSError, ValueError, RuntimeError) as exc:
                info = {"signature": f"Unavailable ({type(exc).__name__})"}
            key = os.path.normcase(path)
            with self.lock:
                previous = self.cache.get(key)
                self.cache[key] = info
                self.recheck[key] = time.monotonic() + 900
            if previous != info:
                self.agent.emit("Executable inspection", "image", "Inspected", path=path, **info)
