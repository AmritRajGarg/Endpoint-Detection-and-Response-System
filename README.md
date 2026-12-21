# Vigil | Endpoint detection and response

Vigil processes Linux process executions, matches five Sigma rules, and records alerts and response jobs. FastAPI serves the dashboard and API. Apache Kafka buffers events between authenticated ingestion and detection. A single Python worker owns the consumer, SQLite ledger and response dispatcher.

## Start here

## Start here

Vigil offers three ways to get started. Explore the dashboard in your browser with no installation, run the Python demo to see how Sigma rules detect suspicious activity in sample events, or start the full FastAPI and Kafka backend to collect and analyze telemetry from Linux endpoints.

### 1. Download and extract the project

1. [Download the project ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/heads/main.zip) or open the [GitHub repository](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System) and select **Code → Download ZIP**.
2. Save the ZIP in **Downloads**. On Windows, right-click it, select **Extract All**, choose a folder under **Documents**, and click **Extract**. On macOS, double-click the ZIP. On Linux, use **Extract Here** in the file manager.
3. Open the extracted folder, usually named `Endpoint-Detection-and-Response-System-main`. If you see another folder inside, open it until you see `dashboard.html`, `Start demo.cmd`, `app.py`, `compose.yaml`, and the `rules` folder together. This is the **project folder**. Keep all these files together.
4. Choose one path below. You can go straight to **C** for the full backend. Paths A and B are independent demos.

| What you want to do | What to install | How to start |
| --- | --- | --- |
| [A. Explore the dashboard](#a-offline-dashboard) | A web browser | Double-click `dashboard.html` |
| [B. Run the Python detector on sample data](#b-python-demo) | Python 3.11 or newer | Run the Windows launcher or the terminal commands below |
| [C. Start FastAPI, Kafka and persistent storage](#c-full-backend) | Docker with Compose v2 or later | Configure two keys and run Docker Compose |
| [D. Monitor real Linux processes](#d-live-linux-monitoring) | Running backend plus a Linux host with BCC and matching kernel headers | Start `sensor.py` separately on the Linux host |

**How to open a terminal in the project folder**

- **Windows** — Open the folder in File Explorer, click its address bar, type `powershell`, and press Enter.
- **macOS** — In Finder, right-click the project folder and choose **Services → New Terminal at Folder**. Alternatively, open Terminal, type `cd ` with a trailing space, drag the folder into Terminal, and press Return.
- **Linux** — Right-click inside the project folder and choose **Open in Terminal**.

Run each command in its own line. Use `dir` in PowerShell or `ls` on macOS and Linux to confirm you see `compose.yaml` and `app.py`.

## A. Offline dashboard

Double-click **dashboard.html** in the extracted folder. If asked, choose Edge or Chrome. The header should say **Offline demo**. You can inspect sample alerts, change their status, and browse **Endpoints**, **Events**, and **Rules**. Refreshing the page resets the preview. Close the tab to stop it.

This version runs entirely in the browser with synthetic data. It requires no key, Python, Docker, internet connection after download, or server. It does not monitor your computer.

## B. Python demo

This version runs the Python detector and FastAPI dashboard locally. Allow internet access for the first dependency installation. Python 3.13 was used for testing.

### Windows

1. Open PowerShell in the project folder and run `py -3 --version`. If the command is missing or reports a version below 3.11, install [Python for Windows](https://www.python.org/downloads/windows/) with the Python launcher. Reopen PowerShell and check again.
2. In File Explorer, double-click **Start demo.cmd**. Windows may display it as **Start demo** if extensions are hidden.
3. Leave the command window open. The launcher uses prepared workspace packages when available. A fresh GitHub download creates a local `.venv` folder and installs the packages listed in `requirements.txt`. The first start may take several minutes.
4. When the server is ready, the browser opens automatically. If it does not, copy the **Open http://…** address printed in the command window. The usual address is [http://127.0.0.1:8765/](http://127.0.0.1:8765/). If that port is busy, the launcher chooses another available port.

If double-clicking fails, run the launcher from PowerShell to see its messages.

```powershell
& ".\Start demo.cmd"
```

If the `py` command is unavailable but `python --version` shows Python 3.11 or newer, start the demo manually.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe demo.py
```

### Linux and macOS

Run `python3 --version`. Install [Python 3.11 or newer](https://www.python.org/downloads/) if needed. On Debian or Ubuntu, install `python3-venv` if creating the environment reports that venv is unavailable. Run these commands in the project folder.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
```

### Check the demo and stop it

Look for **Demo data** and a populated alert table. No analyst key is required. Open a critical row to inspect the parent process, image, user ID, ATT&CK technique and simulated response. Change the status to **Investigating**, click **Save status**, and filter by that status.

The demo feeds synthetic data to the same detector and ledger in memory. It skips Kafka, agent intake, webhooks and real isolation. To stop the server, press **Ctrl+C** in its terminal. Closing the browser alone leaves the server running. Restarting clears demo data. To start again, reopen the Windows launcher or run `.venv/bin/python demo.py` from the project folder on Linux or macOS.

## C. Full backend

This starts the FastAPI service, Kafka broker, detection worker and persistent SQLite ledger. **An empty dashboard on first startup is expected.** Send a test record in step 5, then follow section D for real events. Endpoint isolation starts in simulation mode.

### 1. Install and start Docker

On Windows or macOS, install [Docker Desktop](https://docs.docker.com/desktop/), complete its setup, and open it. On Windows, follow any WSL 2 or virtualization prompts and use Linux containers. On Linux, install [Docker Engine](https://docs.docker.com/engine/install/) and the [Compose plugin](https://docs.docker.com/compose/install/linux/). Wait for Docker to report that the engine is running.

In the project terminal, run the following checks. The first should list a server as well as a client. The second should report a Compose version.

```sh
docker version
docker compose version
```

Docker supplies the Python backend and Kafka runtime. You can run this path without installing Python, Java or Kafka directly on your computer. Keep Docker running while using Vigil.

### 2. Generate two private keys

Use a password manager to generate two different random strings of at least 32 letters and digits. Alternatively, run the following command **twice** and save each result separately. The first run downloads the Python image.

```sh
docker run --rm python:3.13-slim python -c "import secrets; print(secrets.token_urlsafe(32))"
```

If Python is already installed, you can instead run `python -c "import secrets; print(secrets.token_urlsafe(32))"` twice. Use `python3` on macOS or Linux if needed.

### 3. Save the settings

Create a plain text file named **.env** beside `compose.yaml`. On Windows, open Notepad, paste the lines below, then choose **File → Save As**, select **All files**, and enter `.env` as the filename. Check that the saved name is exactly `.env` with no `.txt` extension. On macOS or Linux, use a plain text editor or run `nano .env`, paste the settings, then press **Ctrl+O**, **Enter**, and **Ctrl+X**.

Replace `REPLACE_ANALYST_KEY` with the first key and `REPLACE_AGENT_KEY` with the second. Keep the quotes and braces exactly as shown.

```dotenv
ANALYST_KEY=REPLACE_ANALYST_KEY
AGENT_KEYS='{"linux-01":"REPLACE_AGENT_KEY"}'
ISOLATION=simulate
```

The **analyst key** signs you into the dashboard. The **agent key** authorizes events from the endpoint named `linux-01`. Each additional endpoint needs its own unique key. Keep `.env` private and out of GitHub. Add `.env` on its own line to both `.gitignore` and `.dockerignore` in the project folder, creating those files if absent.

### 4. Launch the services and sign in

```sh
docker compose up --build -d
docker compose ps
```

The first run downloads images and builds the API. Wait for **kafka** to be healthy and **api** to be running. To watch the startup messages, run the following command.

```sh
docker compose logs -f api
```

When you see **Application startup complete**, press **Ctrl+C** to leave the log view. The services keep running in the background.

1. Open [the health check](http://127.0.0.1:8000/health). A working API returns `{"mode":"kafka"}`.
2. Open [the dashboard](http://127.0.0.1:8000/).
3. Paste only the value after `ANALYST_KEY=` into **Analyst key** and select **Connect**. The browser keeps it for the tab session.

### 5. Verify ingestion

With `ISOLATION=simulate` and the example endpoint name `linux-01`, run the following in your project terminal. The command opens Python inside the running API container.

```sh
docker compose exec api python
```

At the `>>>` prompt, paste these lines. They use the configured agent key internally and submit one synthetic record. The named shell is only a field in the sample event.

```python
import datetime, json, os, urllib.request, uuid
key = json.loads(os.environ["AGENT_KEYS"])["linux-01"]
event = dict(event_id=str(uuid.uuid4()), endpoint="linux-01", timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(), Image="/bin/bash", ParentName="nginx", ProcessId=4201, UserId=33)
request = urllib.request.Request("http://127.0.0.1:8000/api/events", data=json.dumps(event).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
print(urllib.request.urlopen(request, timeout=15).status)
exit()
```

To run the same test from a separate Python environment on the collector, set its `AGENT_KEY` environment variable to the key for `linux-01` and replace the second line with `key = os.environ["AGENT_KEY"]`.

Expect HTTP 202 after Kafka acknowledgement, then one critical T1059.004 alert with a simulated isolation job. Resending the same payload preserves the original result. A timeout can occur after Kafka receives an event. Reuse the same endpoint and event ID on retry. An unknown key or key for a different host yields 401. Invalid schemas yield 422.

### 6. Stop and restart the backend

From the project folder, use `docker compose stop` to stop the containers and `docker compose start` to start them again. Run `docker compose ps` to check readiness, then reopen the port 8000 dashboard. If you changed code or settings, run `docker compose up --build -d` again. After `docker compose down`, use `docker compose up -d` to recreate the containers. Named volumes retain the ledger and broker data.

### Network and existing broker setup

The API binds to loopback through Compose. For remote agents, put an authenticated, TLS-terminating reverse proxy in front of the collector. Limit body size and request rates there. Keep the plaintext Kafka listener private to the Compose network and restrict all broker writes to the API. The consumer trusts records from that topic.

For a local Python installation with an existing private broker, install requirements as above, export the same variables into the process environment, set `KAFKA_BOOTSTRAP` to the broker address and run `uvicorn app:app --host 127.0.0.1 --port 8000 --workers 1`. Allow topic creation or create `edr.process.v1` beforehand. The consumer group is `edr-ledger-v1`. Set `EDR_DB` to a durable path, default `edr.db`. Keep the ledger and broker offsets together when recovering.

## D. Live Linux monitoring

The Compose stack starts the collector. Each monitored machine needs its own sensor. The included eBPF probe runs on Linux. Running Docker Desktop on Windows or macOS alone does not capture native Windows or macOS processes.

### Collect real process telemetry

On an enrolled Linux host, install matching kernel headers, BCC with its system Python bindings, and enable syscall tracepoints. On Debian or Ubuntu with matching distribution kernels, the packages typically include `python3-bpfcc`, `bpfcc-tools` and the kernel's `linux-headers` package. Use the distribution Python that can import `bcc`. See [BCC installation](https://github.com/iovisor/bcc/blob/master/INSTALL.md).

Copy `sensor.py` to the Linux host. In a privileged service environment, provide `ENDPOINT=linux-01`, the corresponding `AGENT_KEY` and `COLLECTOR=https://your-collector-host`. For a colocated collector use `http://127.0.0.1:8000`. Start with `/usr/bin/python3 sensor.py`. In another terminal run `/usr/bin/true` and look for that executable in Events.

For a first test on a supported Ubuntu host running both the collector and the sensor, open Bash in the project folder. Install the BCC dependencies and verify the import.

```bash
sudo apt update
sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
/usr/bin/python3 -c "from bcc import BPF; print('BCC available')"
```

Start the sensor with the following commands. When prompted, paste the agent key for `linux-01` and press Enter. The key stays hidden as you type. For a separate Linux machine, change the collector URL to the HTTPS address configured above before starting the sensor. Localhost on a remote machine points back to that machine.

```bash
export ENDPOINT=linux-01
export COLLECTOR=http://127.0.0.1:8000
read -rsp "Agent key: " AGENT_KEY
export AGENT_KEY
sudo --preserve-env=ENDPOINT,COLLECTOR,AGENT_KEY /usr/bin/python3 sensor.py
```

Keep that terminal running. Open a second terminal on the monitored host and run `/usr/bin/true`. Look for the new process under **Events** on port 8000. Ordinary processes can appear there without creating an alert. Press **Ctrl+C** in the sensor terminal to stop collection, then run `unset AGENT_KEY`. Start the sensor again after a reboot if you run it manually.

The BCC program pairs execve entry and return by thread identity, emits successful calls and captures the requested filename, UID, PID and parent's kernel command name. It excludes arguments. Relative paths, renamed binaries, truncated parent names, execveat, certain thread-ID transitions, parent changes and paths of 255 bytes or more can reduce coverage. The clock comes from userspace at perf-buffer delivery. The sender retries transient failures with the same event ID. Its 8,192-record memory queue and kernel buffers can drop events under pressure. Monitor stderr for loss. Restarting the sensor clears buffered records.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| Browser says “connection refused” | Start the correct server first. For the Python demo, use the exact URL printed in its open window. For Kafka, check `docker compose ps` and `docker compose logs --tail=60 api kafka`. |
| GitHub shows HTML code | Extract the downloaded ZIP and open the local `dashboard.html` file in your browser. |
| Windows launcher closes immediately | Run it from PowerShell as shown in B. Check the Python version, internet access and package installation messages. |
| Docker cannot connect to its daemon | Start Docker Desktop or the Linux Docker service and retry `docker version`. |
| Compose cannot find its configuration | Check that the current directory contains `compose.yaml`. |
| Missing keys or invalid agent map | Check the filename `.env`, the quotes around the JSON map, and the two different keys. Run `docker compose up -d` after saving changes. |
| Port 8000 is already in use | In `compose.yaml`, change the mapping to `127.0.0.1:8001:8000`, run `docker compose up -d`, and use port 8001 in your browser and local sensor URL. Keep port 8000 in the container test. |
| Analyst access prompt | Use the analyst key from the server's `.env` on port 8000. For a key-free demo, follow A or B. |
| Empty dashboard | Submit the sample event in C, step 5. If it works, check the sensor's endpoint name, agent key and collector URL. |
| BCC import or probe attachment fails | Verify the system Python bindings, matching kernel headers, syscall tracepoints and permission to load BPF programs on that Linux host. |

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

## License

This project uses the [GNU General Public License v3.0](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/main/LICENSE).
