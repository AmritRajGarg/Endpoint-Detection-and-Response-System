"""Linux BCC sensor. Run on the enrolled endpoint with the system Python."""
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

PROGRAM = r"""
#include <linux/sched.h>
struct process_event {
    u32 pid;
    u32 uid;
    char parent[16];
    char image[256];
};
BPF_TABLE("lru_hash", u64, struct process_event, inflight, 16384);
BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    u64 key = bpf_get_current_pid_tgid();
    struct process_event event = {};
    event.pid = key >> 32;
    event.uid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = task->real_parent;
    bpf_probe_read_kernel_str(event.parent, sizeof(event.parent), parent->comm);
    int size = bpf_probe_read_user_str(event.image, sizeof(event.image), args->filename);
    if (size > 1 && size < sizeof(event.image))
        inflight.update(&key, &event);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_execve) {
    u64 key = bpf_get_current_pid_tgid();
    struct process_event *event = inflight.lookup(&key);
    if (event && args->ret == 0)
        events.perf_submit(args, event, sizeof(*event));
    inflight.delete(&key);
    return 0;
}
"""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def sender(records, url, key):
    client = urllib.request.build_opener(NoRedirect)
    while True:
        body = records.get()
        request = urllib.request.Request(url, body, headers={
            "Authorization": "Bearer " + key, "Content-Type": "application/json"})
        delay = 1
        while True:
            try:
                with client.open(request, timeout=12) as response:
                    if response.status == 202:
                        break
            except urllib.error.HTTPError as exc:
                print("Ingestion HTTP error", exc.code, file=sys.stderr)
                if exc.code in (400, 422):
                    print("Discarded malformed event", file=sys.stderr)
                    break
            except OSError:
                print("Collector unreachable", file=sys.stderr)
            time.sleep(delay)
            delay = min(delay * 2, 30)


def main():
    from bcc import BPF
    endpoint = os.environ["ENDPOINT"]
    url = os.environ["COLLECTOR"].rstrip("/") + "/api/events"
    parsed = urlsplit(url)
    if parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1")):
        raise ValueError("Use HTTPS for remote collectors")
    records = queue.Queue(8192)
    sensor = BPF(text=PROGRAM)

    def receive(cpu, data, size):
        raw = sensor["events"].event(data)
        event = dict(endpoint=endpoint, event_id=str(uuid.uuid4()),
                     timestamp=datetime.now(timezone.utc).isoformat(),
                     Image=raw.image.decode(errors="replace"),
                     ParentName=raw.parent.decode(errors="replace") or "unknown",
                     ProcessId=raw.pid, UserId=raw.uid)
        try:
            records.put_nowait(json.dumps(event).encode())
        except queue.Full:
            print("Sensor queue full, dropped one event", file=sys.stderr)

    threading.Thread(target=sender, args=(records, url, os.environ["AGENT_KEY"]), daemon=True).start()
    sensor["events"].open_perf_buffer(receive, page_cnt=64,
        lost_cb=lambda count: print("Lost kernel events", count, file=sys.stderr))
    while True:
        sensor.perf_buffer_poll()


if __name__ == "__main__":
    main()
