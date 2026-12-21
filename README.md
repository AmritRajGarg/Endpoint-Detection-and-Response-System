# Vigil | Endpoint detection and response

Vigil processes Linux process executions, matches five Sigma rules, and records alerts and response jobs. FastAPI serves the dashboard and API. Apache Kafka buffers events between authenticated ingestion and detection. A single Python worker owns the consumer, SQLite ledger and response dispatcher.

## Try the dashboard

For an immediate offline preview, double-click **dashboard.html** and open it in Edge or Chrome. Sample events and alert interactions run in the browser. Refreshing the page resets the preview. This mode requires no key, Python, or server.

For the Python demo, start the launcher and keep its console open. It opens [127.0.0.1:8765](http://127.0.0.1:8765/) when ready, or another available local port if 8765 is busy. The Kafka deployment on port 8000 requires its configured analyst key.

On Windows, open **Start demo.cmd** with Python 3.11 or newer installed. It uses the prepared workspace packages when available. In a standalone copy it creates a project virtual environment and installs requirements. A browser opens on loopback port 8765. Close the console with Ctrl+C to stop it.

On Linux or macOS, use a virtual environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
```

The demo feeds synthetic data to the same detector and ledger in memory. It skips Kafka, agent intake, webhooks and real isolation. Open a critical row to inspect the parent process, image, user ID, ATT&CK technique and simulated response. Change the status to Investigating and filter by status. Restarting clears the demo.

## Run the Kafka pipeline

Use Docker with Compose v2. Run from the project folder. Generate two distinct random keys using a password manager or run the following command for each key.

```sh
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Create a private local `.env` file in this folder. Replace both example values with the generated keys. Use a unique agent key for each endpoint. Keep this file out of version control.

```dotenv
ANALYST_KEY=REPLACE_ANALYST_KEY
AGENT_KEYS='{"linux-01":"REPLACE_AGENT_KEY"}'
ISOLATION=simulate
```

```sh
docker compose up --build -d
docker compose logs -f api
```

Open [the dashboard](http://127.0.0.1:8000/) and enter the analyst key. The browser stores it for the tab session. The API binds to loopback through Compose. For remote agents, put an authenticated, TLS-terminating reverse proxy in front of the collector. Limit body size and request rates there. Keep the plaintext Kafka listener private to the Compose network and restrict all broker writes to the API. The consumer trusts records from that topic.

For a local Python installation with an existing private broker, install requirements as above, export the same variables into the process environment, set `KAFKA_BOOTSTRAP` to the broker address and run `uvicorn app:app --host 127.0.0.1 --port 8000 --workers 1`. Allow topic creation or create `edr.process.v1` beforehand. The consumer group is `edr-ledger-v1`. Set `EDR_DB` to a durable path, default `edr.db`. Keep the ledger and broker offsets together when recovering.

## Verify ingestion

With simulation enabled, use this Python snippet from an environment with the agent key set as `AGENT_KEY`. It submits a synthetic process record. It does not execute the named process.

```python
import datetime, json, os, urllib.request, uuid

event = dict(event_id=str(uuid.uuid4()), endpoint="linux-01",
             timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
             Image="/bin/bash", ParentName="nginx", ProcessId=4201, UserId=33)
request = urllib.request.Request("http://127.0.0.1:8000/api/events",
    data=json.dumps(event).encode(), headers={"Content-Type": "application/json",
    "Authorization": "Bearer " + os.environ["AGENT_KEY"]})
print(urllib.request.urlopen(request, timeout=15).status)
```

Expect HTTP 202 after Kafka acknowledgement, then one critical T1059.004 alert with a simulated isolation job. Resending the same payload preserves the original result. A timeout can occur after Kafka receives an event. Reuse the same endpoint and event ID on retry. An unknown key or key for a different host yields 401. Invalid schemas yield 422.

## Collect real process telemetry

On an enrolled Linux host, install matching kernel headers, BCC with its system Python bindings, and enable syscall tracepoints. On Debian or Ubuntu with matching distribution kernels, the packages typically include `python3-bpfcc`, `bpfcc-tools` and the kernel's `linux-headers` package. Use the distribution Python that can import `bcc`. See [BCC installation](https://github.com/iovisor/bcc/blob/master/INSTALL.md).

Copy `sensor.py` to the Linux host. In a privileged service environment, provide `ENDPOINT=linux-01`, the corresponding `AGENT_KEY` and `COLLECTOR=https://your-collector-host`. For a colocated collector use `http://127.0.0.1:8000`. Start with `/usr/bin/python3 sensor.py`. In another terminal run `/usr/bin/true` and look for that executable in Events.

The BCC program pairs execve entry and return by thread identity, emits successful calls and captures the requested filename, UID, PID and parent's kernel command name. It excludes arguments. Relative paths, renamed binaries, truncated parent names, execveat, certain thread-ID transitions, parent changes and paths of 255 bytes or more can reduce coverage. The clock comes from userspace at perf-buffer delivery. The sender retries transient failures with the same event ID. Its 8,192-record memory queue and kernel buffers can drop events under pressure. Monitor stderr for loss. Restarting the sensor clears buffered records.

## Detection and response policy

| Observed activity | Severity | ATT&CK |
| --- | --- | --- |
| Web server spawning a shell | Critical | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| Web server spawning curl or wget | High | [T1105](https://attack.mitre.org/techniques/T1105/) |
| Unshadow utility execution | High | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| Network configuration tools launched by a shell | Medium | [T1016](https://attack.mitre.org/techniques/T1016/) |
| Crontab execution | Low | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) |

The rules are experimental heuristics. A process name alone can match legitimate administration. Calibrate against normal workloads before enabling enforcement. The engine reads a [Sigma](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) subset for Linux process creation with one `selection` map. It ANDs fields, ORs lists, and supports case-insensitive literal comparison, contains, startswith and endswith on Image and ParentName. Unsupported conditions and wildcards fail at startup. Restart after editing YAML.

Every match creates a dashboard alert. Set `ALERT_WEBHOOK` to an HTTPS JSON receiver for outbound notifications. Each request includes a stable Idempotency-Key, rule, severity, alert ID, endpoint, receipt time and techniques. The receiver should deduplicate retries. After six unsuccessful attempts delivery is marked Failed.

Isolation defaults to simulation. To enable Microsoft Defender for Endpoint, supply all three settings below to the API and restart it.

- `ISOLATION=defender`
- `DEFENDER_IDS` as a JSON map from enrolled endpoint names to verified 40-character Defender machine IDs
- `DEFENDER_TOKEN` as a valid application access token for the Defender API with permissions for [isolation](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine) and [machine action polling](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machineaction-object). Refresh the token externally and restart the API before expiration.

Critical detections on mapped machines within five minutes of the server clock request full isolation. A pending response is polled. An ambiguous submission becomes Unconfirmed to prevent blind retries. Check that state in Defender. Existing active, successful or unconfirmed jobs suppress further isolation for that machine. Release the device in Defender, verify completion there, then open the original alert and choose **Confirm release in Defender** to re-enable automated isolation. Changing triage status only updates the case. The release confirmation records an analyst assertion.

## Operating limits and verification

The dashboard refreshes every two seconds. Alert totals and filters cover the latest 200 alerts. Events shows the latest 100 executions. Endpoint rollups and event volume use receipt time over 60 calendar-minute buckets. The ledger persists locally with no automatic retention policy. Size storage for the workload. The supplied single-broker, single-worker configuration is a development deployment.

`GET /health` reports worker liveness. A stopped consumer or dispatcher yields 503. Check broker connectivity separately. The ledger records malformed Kafka offsets in the rejected table. Consumer offsets advance after the event, alert and response jobs commit. The in-process response dispatcher resumes queued jobs after restart.

Run `python -m unittest -v` from this folder with dependencies installed. Set `TEST_KAFKA` to the address of a fresh disposable broker to include the integration test. That test uses the normal consumer group and requires an empty topic. Docker Compose stops with `docker compose down` and retains its named volumes.

Verified on Windows with Python 3.13, Apache Kafka 4.4.0 and headless Edge. Webhook and Defender tests used mock transports. The Linux eBPF probe, Docker Compose stack and real external services require separate environment validation.
