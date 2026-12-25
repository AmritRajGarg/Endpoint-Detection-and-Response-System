"""Local Windows operations. Every target is derived from a saved alert."""
import ctypes
import hashlib
import ipaddress
import os
from pathlib import Path
import stat
import subprocess
import time

import psutil
import win32api
import win32con
import win32gui
import win32process
from win32com.shell import shell, shellcon


def monitored_folders():
    return [Path.home() / "Downloads",
            Path(shell.SHGetFolderPath(0, shellcon.CSIDL_DESKTOPDIRECTORY, None, 0))]


def local_file(raw, folders, exclude):
    path = Path(raw)
    if (not path.is_absolute() or len(path.drive) != 2 or ":" in str(path)[2:]
            or ".." in path.parts or not any(path.is_relative_to(p) for p in folders)):
        raise ValueError("Choose a local file in a monitored Desktop or Downloads folder.")
    if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3:
        raise ValueError("Only local fixed drives are supported.")
    for part in [*reversed(path.parents), path]:
        if part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Links and cloud placeholders are excluded.")
    s = path.stat()
    if (path.resolve().is_relative_to(exclude) or s.st_nlink != 1 or not stat.S_ISREG(s.st_mode)
            or s.st_size > 64*1024**2):
        raise ValueError("Only regular, single-link files up to 64 MiB outside Vigil storage are supported.")
    return path


def fingerprint(path):
    initial = path.stat()
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    current = path.stat()
    if (initial.st_ino, initial.st_mtime_ns, initial.st_size) != (
            current.st_ino, current.st_mtime_ns, current.st_size):
        raise ValueError("File changed during review.")
    return dict(sha256=digest, identity=str(current.st_ino), modified=current.st_mtime_ns)


def desktop(message):
    hwnd = win32gui.CreateWindow("Static", "Vigil", 0, 0, 0, 0, 0, 0, 0, 0, None)
    try:
        icon = win32gui.LoadIcon(0, win32con.IDI_INFORMATION)
        win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, (hwnd,1,win32gui.NIF_ICON|win32gui.NIF_TIP,0,icon,"Vigil"))
        win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY,
            (hwnd,1,win32gui.NIF_INFO,0,icon,"Vigil",message[:240],5000,"Vigil security alert",1))
        for _ in range(50):
            win32gui.PumpWaitingMessages()
            time.sleep(.1)
    finally:
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd,1))
        finally:
            win32gui.DestroyWindow(hwnd)
    return "Notification submitted to Windows. Visibility depends on notification settings."


def terminate(target):
    pid = int(target["pid"])
    me = psutil.Process()
    if pid < 5 or pid in {me.pid, *(p.pid for p in me.parents())}:
        raise ValueError("Vigil, its parent processes and system processes are protected.")
    proc = psutil.Process(pid)
    path = Path(proc.exe()).resolve()
    if (path != Path(target["path"]).resolve() or proc.username().casefold()!=me.username().casefold()
            or path.is_relative_to(Path(win32api.GetWindowsDirectory()).resolve())
            or path.name.lower() in {"explorer.exe","msmpeng.exe","securityhealthservice.exe"}):
        raise ValueError("Process owner or image changed, or the selected process is protected.")
    # Verify the creation time on the very handle used for termination.
    handle = win32api.OpenProcess(win32con.PROCESS_TERMINATE | 0x1000, False, pid)
    try:
        created = win32process.GetProcessTimes(handle)["CreationTime"].timestamp()
        if abs(created-target["started"]) > .002 or proc.create_time() != target["started"]:
            raise ValueError("Process identity changed. No action taken.")
        win32api.TerminateProcess(handle, 1)
    finally:
        handle.Close()
    return f"Termination requested for verified process {pid}."


def firewall(ip, number, remove):
    import pythoncom
    import win32com.client
    address = ipaddress.ip_address(ip)
    if not address.is_global or address.is_multicast or address.is_reserved or "%" in ip:
        raise ValueError("A single public IP is required.")
    name = f"Vigil outbound {int(number)} · {address}"
    pythoncom.CoInitialize()
    try:
        rules = win32com.client.Dispatch("HNetCfg.FwPolicy2").Rules
        if remove:
            rule = rules.Item(name)
            addr = rule.RemoteAddresses.split("/")[0]
            if (rule.Grouping != "Vigil" or rule.Direction != 2 or rule.Action != 0 or
                    ipaddress.ip_address(addr) != address or "," in rule.RemoteAddresses):
                raise ValueError("Firewall rule no longer matches the recorded action.")
            rules.Remove(name)
            return "Removed the Vigil outbound rule."
        rule = win32com.client.Dispatch("HNetCfg.FWRule")
        rule.Name, rule.Grouping = name, "Vigil"
        rule.Protocol, rule.Direction, rule.Action = 256, 2, 0
        rule.RemoteAddresses = str(address)
        rule.Enabled = True
        rules.Add(rule)
        return "Created an outbound Windows Firewall rule for " + str(address)
    finally:
        pythoncom.CoUninitialize()


class WindowsActions:
    def __init__(self, folder, roots=None):
        self.folder = Path(folder).resolve()
        self.roots = roots or monitored_folders()

    def fingerprint(self, target):
        path = local_file(target["path"], self.roots, self.folder)
        if path.stat().st_mtime > target["observed"]+2:
            raise ValueError("The file changed after detection.")
        return fingerprint(path)

    def move(self, target, number, restore):
        vault = self.folder / "quarantine"
        vault.mkdir(exist_ok=True)
        if vault.resolve()!=vault or vault.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Quarantine folder is redirected.")
        original = Path(target["path"])
        isolated = vault / f"{int(number)}.isolated"
        if restore:
            if (not any(original.is_relative_to(p) for p in self.roots) or
                    original.parent.resolve()!=original.parent or original.exists()):
                raise ValueError("Original location changed or is occupied. Nothing overwritten.")
            src, dest = isolated, original
        else:
            src, dest = local_file(str(original), self.roots, self.folder), isolated
        if (src.is_symlink() or src.stat().st_nlink != 1 or src.drive.lower()!=dest.drive.lower()
                or any(target[key]!=value for key,value in fingerprint(src).items())):
            raise ValueError("File identity or volume changed. Nothing moved.")
        # Windows rename is atomic on a single volume and refuses an existing destination.
        src.rename(dest)
        return "Restored original file." if restore else "Moved to the local quarantine folder."

    def execute(self, operation, target, number):
        if operation == "notify":
            return desktop(target["message"])
        if operation == "terminate":
            return terminate(target)
        if operation in ("quarantine","restore"):
            return self.move(target, number, operation=="restore")
        if operation in ("block","unblock","scan"):
            if not ctypes.windll.shell32.IsUserAnAdmin():
                raise ValueError("Relaunch Vigil as a Windows administrator for this action.")
            if operation == "scan":
                shell_path = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
                result = subprocess.run([str(shell_path), "-NoProfile", "-NonInteractive", "-Command",
                    "Start-MpScan -ScanType QuickScan -ErrorAction Stop"],
                    creationflags=subprocess.CREATE_NO_WINDOW, capture_output=True, timeout=900)
                if result.returncode:
                    raise ValueError("Defender did not complete the scan. Check Windows Security.")
                return "Defender quick scan completed. Review Windows Security for findings."
            return firewall(target["ip"], number, operation=="unblock")
        raise ValueError("Unknown Windows operation.")
