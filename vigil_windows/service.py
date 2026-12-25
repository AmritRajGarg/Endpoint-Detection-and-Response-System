"""Optional SCM host for the machine-wide, monitor-only Windows installation."""
import ctypes
from pathlib import Path
import stat
import sys

import pywintypes
import servicemanager
import win32file
import win32security
import win32service as scm
import win32serviceutil
from win32com.shell import shell, shellcon

NAME = "VigilEndpoint"
PORT = 8788


def program_path():
    return Path(shell.SHGetFolderPath(0,shellcon.CSIDL_PROGRAM_FILES,None,0)) / "Vigil" / "Vigil.exe"


def data_path():
    return Path(shell.SHGetFolderPath(0,shellcon.CSIDL_COMMON_APPDATA,None,0)) / NAME


def require_installed():
    if not getattr(sys,"frozen",False) or Path(sys.executable).resolve()!=program_path():
        raise SystemExit("Install Vigil with the MSI and run the copy in Program Files.")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Open PowerShell as a Windows administrator to manage the service.")


def secure_directory(path):
    # Grant the individual service SID access, not every process running as LocalService.
    sec = win32security
    service_sid = sec.LookupAccountName(None, "NT SERVICE\\" + NAME)[0]
    sid = sec.ConvertSidToStringSid(service_sid)
    policy = ("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
              f"(A;OICI;0x1301bf;;;{sid})")
    descriptor = sec.ConvertStringSecurityDescriptorToSecurityDescriptor(policy,1)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    if not path.exists():
        win32file.CreateDirectory(str(path),attributes)
    if not path.is_dir() or path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise SystemExit("Service data must be a local directory without redirection.")
    actual = sec.GetNamedSecurityInfo(str(path),sec.SE_FILE_OBJECT,
                                      sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION)
    acl = actual.GetSecurityDescriptorDacl()
    trusted = {"S-1-5-32-544", "S-1-5-18"}
    if (sec.ConvertSidToStringSid(actual.GetSecurityDescriptorOwner()) not in trusted
            or not acl or acl.GetAceCount()!=3 or
            {sec.ConvertSidToStringSid(acl.GetAce(i)[2]) for i in range(3)} != trusted|{sid}):
        raise SystemExit("Existing service data permissions require administrator review.")


def install(setup):
    require_installed()
    from .auth import Accounts
    from .storage import Store
    manager = scm.OpenSCManager(None,None,scm.SC_MANAGER_CONNECT | scm.SC_MANAGER_CREATE_SERVICE)
    service = None
    try:
        service = scm.CreateService(manager,NAME,"Vigil Endpoint Monitor",scm.SERVICE_ALL_ACCESS,
            scm.SERVICE_WIN32_OWN_PROCESS,scm.SERVICE_DISABLED,scm.SERVICE_ERROR_NORMAL,
            f'"{program_path()}" --service',None,0,None,r"NT AUTHORITY\LocalService",None)
        try:
            scm.ChangeServiceConfig2(service,scm.SERVICE_CONFIG_SERVICE_SID_INFO,
                                     scm.SERVICE_SID_TYPE_UNRESTRICTED)
            folder = data_path()
            secure_directory(folder)
            setup(Accounts(Store(folder/"vigil.db")))
            scm.ChangeServiceConfig(service,scm.SERVICE_NO_CHANGE,scm.SERVICE_AUTO_START,
                scm.SERVICE_NO_CHANGE,None,None,0,None,None,None,None)
        except BaseException:
            scm.DeleteService(service)
            raise
        scm.StartService(service,None)
    finally:
        if service:
            scm.CloseServiceHandle(service)
        scm.CloseServiceHandle(manager)
    win32serviceutil.WaitForServiceStatus(NAME,scm.SERVICE_RUNNING,60)
    print(f"Vigil service is running at http://127.0.0.1:{PORT}/")


def remove():
    require_installed()
    manager = scm.OpenSCManager(None,None,scm.SC_MANAGER_CONNECT)
    try:
        service = scm.OpenService(manager,NAME,scm.SERVICE_ALL_ACCESS)
        try:
            if scm.QueryServiceConfig(service)[3].casefold()!=f'"{program_path()}" --service'.casefold():
                raise SystemExit("Service path does not match this installation.")
            if scm.QueryServiceStatus(service)[1]!=scm.SERVICE_STOPPED:
                scm.ControlService(service,scm.SERVICE_CONTROL_STOP)
                win32serviceutil.WaitForServiceStatus(NAME,scm.SERVICE_STOPPED,60)
            scm.DeleteService(service)
        finally:
            scm.CloseServiceHandle(service)
    finally:
        scm.CloseServiceHandle(manager)
    print("Service removed. The local investigation database was preserved.")


class VigilService(win32serviceutil.ServiceFramework):
    _svc_name_ = NAME
    _svc_display_name_ = "Vigil Endpoint Monitor"
    server = None
    serve = None

    def SvcStop(self):
        self.ReportServiceStatus(scm.SERVICE_STOP_PENDING,waitHint=30000)
        if self.server:
            self.server.should_exit = True

    SvcShutdown = SvcStop

    def ready(self, server):
        self.server = server
        self.ReportServiceStatus(scm.SERVICE_RUNNING)

    def SvcRun(self):
        self.ReportServiceStatus(scm.SERVICE_START_PENDING,waitHint=60000)
        try:
            self.serve(data_path(),PORT,False,self.ready)
        except BaseException as exc:
            servicemanager.LogErrorMsg("Vigil service failed: "+type(exc).__name__)
            raise
        self.ReportServiceStatus(scm.SERVICE_STOP_PENDING)


def dispatch(serve):
    VigilService.serve = staticmethod(serve)
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(VigilService)
    servicemanager.StartServiceCtrlDispatcher()
