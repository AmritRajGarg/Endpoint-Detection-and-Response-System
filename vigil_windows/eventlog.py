"""Read Windows event channels as subscriptions without changing audit policy."""
import re
import xml.etree.ElementTree as ET

import pywintypes
import pythoncom
import win32com.client
import win32event
import win32evtlog as evt

CHANNELS = {
    "Sysmon": ("Microsoft-Windows-Sysmon/Operational", {
        1: ("process", "Created"), 3: ("network", "Connected"), 5: ("process", "Exited"),
        11: ("file", "Created"), 12: ("registry", "Key changed"),
        13: ("registry", "Value set"), 14: ("registry", "Renamed"),
        22: ("dns", "Query"), 23: ("file", "Deleted"), 26: ("file", "Deleted")}),
    "Security": ("Security", {
        4624: ("auth", "Sign-in"), 4625: ("auth", "Sign-in failed"),
        4634: ("auth", "Session ended"), 4648: ("auth", "Explicit credentials"),
        4672: ("auth", "Special privileges assigned"), 4688: ("process", "Created"),
        4689: ("process", "Exited"), 4697: ("auth", "Service installed"),
        4698: ("auth", "Task created"), 4732: ("auth", "Local group member added")}),
    "Windows sessions": ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", {
        21: ("auth", "Session logon"), 23: ("auth", "Session logoff"),
        24: ("auth", "Disconnected"), 25: ("auth", "Reconnected")}),
    "DNS Client": ("Microsoft-Windows-DNS-Client/Operational", {
        3008: ("dns", "Query completed")}),
    "Defender": ("Microsoft-Windows-Windows Defender/Operational", {
        1000: ("defender", "Scan started"), 1001: ("defender", "Scan finished"),
        1006: ("defender", "Threat detected"), 1007: ("defender", "Action taken"),
        1116: ("defender", "Threat detected"), 1117: ("defender", "Action taken"),
        1118: ("defender", "Action failed"), 1119: ("defender", "Critical action error"),
        5001: ("defender", "Real-time protection disabled"),
        5007: ("defender", "Configuration changed")}),
}

FIELDS = {
    "TargetSid", "TargetLogonId", "SubjectLogonId", "TaskName", "ServiceName",
    "MemberName", "MemberSid", "Initiated",
    "Image", "ParentImage", "ParentProcessId", "ProcessId", "ProcessGuid", "ParentProcessGuid",
    "NewProcessId", "NewProcessName", "ProcessName", "ParentProcessName", "User", "SessionID",
    "TargetUserName", "SubjectUserName", "TargetDomainName", "LogonType", "Status", "SubStatus",
    "IpAddress", "Address", "WorkstationName", "TargetFilename", "TargetObject", "EventType",
    "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol", "DestinationHostname",
    "QueryName", "QueryResults", "QueryStatus", "QueryType", "Hashes", "Path", "Threat Name",
    "Severity Name", "Action Name", "Category Name", "Error Code", "Process Name", "Detection ID",
}


def redact(text):
    # Reduce exposure of common credential arguments in the process inventory.
    text = re.sub(r'(?i)(\b(?:password|passwd|pwd|(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|api[_-]?key|(?:client[_-]?)?secret|authorization|cookie)'
                  r'["\x27]?(?:\s*[:=]\s*|\s+))(?:bearer\s+)?("[^"]*"|\x27[^\x27]*\x27|\S+)',
                  r'\1[redacted]', text)
    return re.sub(r'(?i)(https?://)[^/\s@]+@', r'\1[redacted]@', text)[:2048]


def parse_event(source, xml):
    root = ET.fromstring(xml)
    system = root.find("{*}System")
    event_id = int(system.findtext("{*}EventID"))
    category, action = CHANNELS[source][1][event_id]
    details = {"event_id": event_id, "record": system.findtext("{*}EventRecordID"),
               "occurred": system.find("{*}TimeCreated").get("SystemTime")}
    for section in ("EventData", "UserData"):
        node = root.find("{*}" + section)
        if node is None:
            continue
        for child in node.iter():
            name = child.get("Name", child.tag.split("}")[-1])
            if name == "CommandLine" and child.text and source == "Sysmon":
                details[name] = redact(child.text)
            if name in FIELDS and child.text:
                details[name] = redact(child.text)
    raw_pid = details.get("NewProcessId", details.get("ProcessId", ""))
    try:
        pid = int(raw_pid, 16 if raw_pid.lower().startswith("0x") else 10)
    except ValueError:
        pid = None
    return category, action, pid, details


def listen(agent, source):
    channel, types = CHANNELS[source]
    condition = " or ".join(f"EventID={key}" for key in types)
    while not agent.stop.is_set():
        signal = win32event.CreateEvent(None, False, False, None)
        subscription = None
        try:
            config = evt.EvtOpenChannelConfig(channel)
            try:
                enabled, _ = evt.EvtGetChannelConfigProperty(config, evt.EvtChannelConfigEnabled)
            finally:
                config.Close()
            if not enabled:
                agent.health(source, "disabled", "Channel disabled in Windows")
            else:
                subscription = evt.EvtSubscribe(
                    channel, evt.EvtSubscribeToFutureEvents, SignalEvent=signal,
                    Query=f"*[System[{condition}]]")
                agent.health(source, "active", "Subscribed · coverage depends on audit policy")
                while not agent.stop.is_set():
                    if win32event.WaitForSingleObject(signal, 500) != win32event.WAIT_OBJECT_0:
                        continue
                    while not agent.stop.is_set():
                        records = evt.EvtNext(subscription, 64, 0)
                        if not records:
                            break
                        for handle in records:
                            try:
                                xml = evt.EvtRender(handle, evt.EvtRenderEventXml)
                                category, action, pid, fields = parse_event(source, xml)
                                agent.emit(source, category, action, pid, **fields)
                            except (ET.ParseError, KeyError, ValueError, AttributeError):
                                agent.lost(source)
                            finally:
                                handle.Close()
        except pywintypes.error as exc:
            if exc.winerror == 5:
                agent.health(source, "denied", "Access denied · elevated privileges may be required")
            elif exc.winerror in (2, 15007):
                agent.health(source, "missing", "Channel not installed")
            else:
                agent.health(source, "degraded", f"Windows error {exc.winerror}")
        finally:
            if subscription is not None:
                subscription.Close()
            signal.Close()
        agent.stop.wait(30)


def process_trace(agent, action):
    """Observe short-lived processes when the WMI trace provider grants access."""
    source = "WMI " + action.lower()
    pythoncom.CoInitialize()
    events = None
    connection = None
    try:
        connection = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        events = connection.ExecNotificationQuery(f"SELECT * FROM Win32_Process{action}Trace")
        agent.health(source, "active", "Windows process trace subscription")
        while not agent.stop.is_set():
            try:
                event = events.NextEvent(500)
            except pywintypes.com_error as exc:
                code = exc.excepinfo[-1] if exc.excepinfo else exc.hresult
                if code & 0xffffffff == 0x80043001:
                    continue
                raise
            agent.emit(source, "process", "Started" if action == "Start" else "Exited",
                       int(event.ProcessID), ppid=int(event.ParentProcessID),
                       name=str(event.ProcessName), session=int(event.SessionID))
            del event
    except pywintypes.com_error as exc:
        code = (exc.excepinfo[-1] if exc.excepinfo else exc.hresult) & 0xffffffff
        if code in (0x80041003, 0x80070005):
            agent.health(source, "denied", "Windows denied tracing · process snapshots still run")
        else:
            agent.health(source, "degraded", f"WMI error 0x{code:08X}")
    finally:
        del events, connection
        pythoncom.CoUninitialize()
