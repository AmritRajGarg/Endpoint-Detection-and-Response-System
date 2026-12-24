# Vigil | Endpoint Detection and Response

Vigil analyzes Linux process activity and turns suspicious behavior into alerts. Each alert shows the process, its parent, the endpoint, the severity, and the associated MITRE ATT&CK technique. Analysts can review the evidence, track investigations, and inspect automated response actions.

**Vigil 2.0 development update** — [All five milestones are implemented in the Windows development build](#development-progress). The public `main` download still contains the Linux backend and demos. Windows source, the portable ZIP and the MSI installer have not been published here.

## Quick start

Choose a mode based on what you want to try. Both demos use sample data and run without Docker or an analyst key.

| Mode | Requirements | What you can do |
| --- | --- | --- |
| [Offline dashboard](#offline-dashboard) | Web browser | Explore sample alerts and try the investigation workflow. |
| [Python demo](#python-demo) | Python 3.11 or later | Run FastAPI and the detection engine against simulated activity. |
| [Full backend](#full-backend) | Docker Compose or [an existing Kafka broker](#using-an-existing-kafka-broker) | Ingest events, store alerts, and configure response actions. |

For live monitoring, start the full backend and [connect a Linux sensor](#live-linux-monitoring). The sensor runs on each Linux machine you want to monitor.

### Download the project

1. [Download the ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/heads/main.zip) and save it in **Downloads**. You can also select **Code → Download ZIP** on the [repository page](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System).
2. Extract the archive using the instructions for your operating system.

   | Operating system | How to extract the ZIP |
   | --- | --- |
   | Windows | Right-click the ZIP, select **Extract All**, choose a destination under **Documents**, and click **Extract**. |
   | macOS | Double-click the ZIP in Finder. |
   | Linux | Right-click the ZIP in the file manager and select **Extract Here**. |

3. Open the extracted folder, usually named `Endpoint-Detection-and-Response-System-main`. The **project folder** is the directory containing `dashboard.html`, `Start demo.cmd`, `app.py`, `compose.yaml`, and `rules/`. Keep these files together.

## Offline dashboard

1. Double-click `dashboard.html` in the project folder. Choose Edge or Chrome if prompted.
2. Check that the header displays **Offline demo**.
3. Select an alert to review the evidence. Change its status to **Investigating**, click **Save status**, and use the status filter to find it again.
4. Explore **Endpoints**, **Events**, and **Rules** to see how the sample data relates to each alert.

The preview runs entirely in the browser. After download, it works offline without any installation. Refreshing the page resets the sample data and your changes. Close the tab to exit.

## Open a terminal

The Python demo and full backend use commands that run from the project folder. Choose the instructions for your operating system.

- **Windows** — Open the folder in File Explorer, click the address bar, type `powershell`, and press **Enter**.
- **macOS** — In Finder, right-click the folder and select **Services → New Terminal at Folder**. Alternatively, open Terminal, type `cd` followed by a space, drag the folder into Terminal, and press **Return**.
- **Linux** — Right-click an empty area inside the folder and choose **Open in Terminal**.

Run `dir` in PowerShell or `ls` on macOS and Linux. The listing should include `app.py` and `compose.yaml`. Enter the commands in each setup section one line at a time.

## Python demo

The demo starts a local FastAPI server, generates sample process events, and evaluates them against the bundled Sigma rules. It stores results in memory and simulates isolation. Kafka, external sensors, and outgoing webhooks are disabled in this mode.

The first setup requires internet access to download Python packages. Follow the instructions for your operating system.

### Windows

1. [Open PowerShell in the project folder](#open-a-terminal) and run `py -3 --version`. If Python is missing or older than 3.11, install [Python for Windows](https://www.python.org/downloads/windows/) with the Python launcher. Reopen PowerShell and check the version again.
2. In File Explorer, double-click **Start demo.cmd**. Windows may show the name as **Start demo** when file extensions are hidden.
3. Keep the command window open. On the first run, the launcher creates a `.venv` folder for the project's Python packages and installs the dependencies listed in `requirements.txt`. This may take several minutes.

If the window closes unexpectedly, run the launcher from PowerShell to view its messages.

```powershell
& ".\Start demo.cmd"
```

If `py` is unavailable and `python --version` reports Python 3.11 or later, you can run the same setup manually.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe demo.py
```

### macOS and Linux

Check the installed version with `python3 --version`. Install [Python 3.11 or later](https://www.python.org/downloads/) if needed. On Debian or Ubuntu, install the `python3-venv` package if Python reports that `venv` is unavailable.

[Open a terminal in the project folder](#open-a-terminal). These commands create an isolated Python environment, activate it, install dependencies, and start the server.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
```

### Verify the demo

When the server is ready, Vigil opens a browser tab. If the tab does not open, copy the URL printed in the terminal into your browser. The default is [http://127.0.0.1:8765/](http://127.0.0.1:8765/). Vigil selects another port if 8765 is busy.

Look for **Demo data** above the alert table. Select a critical alert and check the executable path, parent process, user ID, ATT&CK technique, and simulated response.

### Stop and restart the demo

Press **Ctrl+C** in the server terminal to stop the demo. The server continues running if you close only the browser tab. Restarting creates a fresh set of sample events.

| Platform | How to restart |
| --- | --- |
| Windows | Double-click **Start demo.cmd**. For a manual installation, run `.\.venv\Scripts\python.exe demo.py` in PowerShell. |
| macOS or Linux | Run `.venv/bin/python demo.py` from the project folder. |

## Full backend

FastAPI accepts authenticated events and sends them to Apache Kafka. A Python worker reads the events, evaluates the rules, and saves events, alerts, and response jobs in SQLite. The dashboard displays the stored results.

The steps below use Docker Compose to run the backend. Docker supplies Python, Java, and Kafka. If you already operate a private Kafka broker, you can [run the backend directly with Python](#using-an-existing-kafka-broker).

### 1. Install Docker

- **Windows or macOS** — Install and open [Docker Desktop](https://docs.docker.com/desktop/). On Windows, follow the setup prompts for WSL 2 or virtualization and select Linux containers.
- **Linux** — Install [Docker Engine](https://docs.docker.com/engine/install/) and the [Docker Compose plugin](https://docs.docker.com/compose/install/linux/).

Keep Docker running. [Open a terminal in the project folder](#open-a-terminal) and verify the installation.

```sh
docker version
docker compose version
```

The first command should display both **Client** and **Server** details. The second should report Compose v2 or later.

### 2. Generate access keys

Create two different random keys. The **analyst key** grants access to the dashboard. The **agent key** lets one endpoint submit events. This guide uses `linux-01` as the endpoint name.

Run the following command **twice** and save each result separately in a password manager. Docker downloads the Python image on the first run.

```sh
docker run --rm python:3.13-slim python -c "import secrets; print(secrets.token_urlsafe(32))"
```

You can also generate two random strings of at least 32 letters and digits with a password manager. With Python installed, run `python -c "import secrets; print(secrets.token_urlsafe(32))"` twice. Use `python3` if required by your system.

### 3. Configure the backend

Create a plain text file named `.env` beside `compose.yaml`. Copy the following settings into it. Replace `REPLACE_ANALYST_KEY` with the first key and `REPLACE_AGENT_KEY` with the second. Preserve the quotes and braces.

```dotenv
ANALYST_KEY=REPLACE_ANALYST_KEY
AGENT_KEYS='{"linux-01":"REPLACE_AGENT_KEY"}'
ISOLATION=simulate
```

- **Windows** — In Notepad, select **File → Save As**, choose **All files**, and enter `.env`. Check that the filename has no extra `.txt` extension.
- **macOS or Linux** — Use a plain text editor or run `nano .env`. After pasting the settings, press **Ctrl+O**, **Enter**, and **Ctrl+X**.

Keep `.env` private. Add `.env` on its own line to both `.gitignore` and `.dockerignore`, creating the files if needed. Assign a unique agent key to each additional endpoint. Keep `ISOLATION=simulate` during setup and testing.

### 4. Start the services and sign in

Run these commands in the project folder.

```sh
docker compose up --build -d
docker compose ps
```

The first run downloads the images and builds the API. Wait until `docker compose ps` shows **kafka** as healthy and **api** as running. To follow the API startup log, run the following command.

```sh
docker compose logs -f api
```

When the log shows **Application startup complete**, press **Ctrl+C** to exit the log viewer. The containers continue running in the background.

1. On the computer running Docker, open the [health check](http://127.0.0.1:8000/health). The expected response is `{"mode":"kafka"}`.
2. Open the [Vigil dashboard](http://127.0.0.1:8000/).
3. Copy the value after `ANALYST_KEY=` from `.env`, paste it into **Analyst key**, and select **Connect**. The browser keeps the key for the current tab session.

A new installation starts with an empty dashboard. The next step sends one sample event through the pipeline.

### 5. Verify event ingestion

With isolation set to `simulate` and the endpoint named `linux-01`, open a Python session inside the running API container.

```sh
docker compose exec api python
```

At the `>>>` prompt, paste the following code. It submits a record describing a web server launching a shell. The executable names are sample data.

```python
import datetime, json, os, urllib.request, uuid
key = json.loads(os.environ["AGENT_KEYS"])["linux-01"]
event = dict(event_id=str(uuid.uuid4()), endpoint="linux-01", timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(), Image="/bin/bash", ParentName="nginx", ProcessId=4201, UserId=33)
request = urllib.request.Request("http://127.0.0.1:8000/api/events", data=json.dumps(event).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
print(urllib.request.urlopen(request, timeout=15).status)
exit()
```

**Expected result** — Python prints `202` after Kafka acknowledges the event. Within a few seconds, the dashboard should show a critical **Web server spawned a Unix shell** alert for `linux-01`. Open the alert to verify technique `T1059.004` and the **Simulated** isolation status.

Each run generates a new event ID. If a request times out, retry with the original endpoint and event ID so Vigil can recognize a duplicate. An HTTP `401` response indicates an invalid key or an endpoint mismatch. An HTTP `422` response indicates a validation error.

To run the test from a separate Python session on the collector, set the `AGENT_KEY` environment variable to the key for `linux-01` and replace the key assignment with `key = os.environ["AGENT_KEY"]`.

### 6. Manage the services

Run these commands from the project folder. Docker stores the SQLite database and Kafka data in named volumes.

| Task | Command |
| --- | --- |
| Check service status | `docker compose ps` |
| Stop the containers | `docker compose stop` |
| Start previously stopped containers | `docker compose start` |
| Apply changes to code or configuration | `docker compose up --build -d` |
| Remove containers and retain the data volumes | `docker compose down` |
| Recreate containers after shutdown | `docker compose up -d` |

After restarting, check the service status and reopen the [dashboard](http://127.0.0.1:8000/).

## Live Linux monitoring

The Linux sensor uses eBPF to observe successful process executions and send them to the running backend. Install the sensor separately on each Linux host. The bundled sensor covers Linux processes only.

### 1. Choose the collector address

The collector is the FastAPI service that receives events. Choose the address based on where the sensor runs.

| Sensor location | Value for `COLLECTOR` |
| --- | --- |
| Same Linux host as the backend | `http://127.0.0.1:8000` |
| Separate Linux host | The HTTPS address of your collector, such as `https://your-collector-host` |

The Compose configuration exposes the API only on the local machine. For remote sensors, configure an authenticated reverse proxy with TLS in front of the collector. Apply request size and rate limits there. Keep Kafka's plaintext listener private to the Compose network and restrict writes to the API. The consumer trusts events published to its topic.

### 2. Install the sensor dependencies

Copy `sensor.py` to the monitored host if the project is on a different computer. The sensor requires kernel headers matching the running kernel, syscall tracepoints, and BPF Compiler Collection (BCC) bindings for the system Python interpreter.

On a supported Ubuntu installation, open Bash in the folder containing `sensor.py` and run the following commands.

```bash
sudo apt update
sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
/usr/bin/python3 -c "from bcc import BPF; print('BCC available')"
```

The last command should print `BCC available`. For Debian or other distributions, consult the [BCC installation guide](https://github.com/iovisor/bcc/blob/master/INSTALL.md) for package names and kernel requirements.

### 3. Start the sensor

Use the endpoint name and agent key you configured in `AGENT_KEYS`. The example assumes the collector runs on the same host. For a remote collector, replace the URL with its HTTPS address before running the commands.

Enter one line at a time. When the **Agent key** prompt appears, paste the key for `linux-01` and press **Enter**. The terminal hides the key as you type. The final command starts the sensor with the privileges needed to load the probe.

```bash
export ENDPOINT=linux-01
export COLLECTOR=http://127.0.0.1:8000
read -rsp "Agent key: " AGENT_KEY
export AGENT_KEY
sudo --preserve-env=ENDPOINT,COLLECTOR,AGENT_KEY /usr/bin/python3 sensor.py
```

### 4. Verify collection

Keep the sensor running. Open a second terminal on the monitored host and run `/usr/bin/true`. In the dashboard, select **Events** and look for that executable on `linux-01`. Vigil creates an alert only when an event matches a detection rule.

To stop collection, press **Ctrl+C** in the sensor terminal and run `unset AGENT_KEY`. Repeat the startup steps after a reboot when running the sensor manually.

## Troubleshooting

| Symptom | Resolution |
| --- | --- |
| GitHub displays HTML source | [Extract the ZIP](#download-the-project) and open the local `dashboard.html` file in a browser. |
| The Windows launcher closes immediately | [Run the launcher in PowerShell](#windows) to read the error. Check the Python version and internet connection. |
| The browser reports a refused connection | For the demo, use the address printed by the running Python server. For the full backend, run `docker compose ps` and `docker compose logs --tail=60 api kafka`. |
| Docker cannot reach the engine | Start Docker Desktop or the Linux Docker service, then retry `docker version`. |
| Compose cannot find its configuration | [Open a terminal](#open-a-terminal) in the folder containing `compose.yaml`. |
| Compose reports missing keys or an invalid agent map | Check the `.env` filename, JSON quotes, and distinct key values. Save your changes and run `docker compose up -d`. |
| Port 8000 is busy | Change the mapping in `compose.yaml` to `127.0.0.1:8001:8000` and run `docker compose up -d`. Use port 8001 for the browser and local sensor. The test inside the container still uses port 8000. |
| The dashboard rejects the analyst key | Copy the value of `ANALYST_KEY` from the backend's `.env` file. Apply recent configuration changes with `docker compose up -d`. |
| The backend shows no events | [Send a test event](#5-verify-event-ingestion). If it succeeds, check the sensor's endpoint name, key, and collector URL. |
| BCC fails to import or attach a probe | Check the system Python bindings, kernel headers, syscall tracepoints, and permission to load BPF programs. |

## Detection rules

Vigil includes five experimental rules for Linux process creation. Each rule assigns a severity and maps the observed behavior to a MITRE ATT&CK technique.

| Observed activity | Severity | ATT&CK |
| --- | --- | --- |
| Web server spawning a shell | Critical | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| Web server spawning curl or wget | High | [T1105](https://attack.mitre.org/techniques/T1105/) |
| Unshadow utility execution | High | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| Network configuration tools launched by a shell | Medium | [T1016](https://attack.mitre.org/techniques/T1016/) |
| Crontab execution | Low | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) |

Legitimate administrative work can trigger these rules. Review matches against normal activity on each host before enabling automated isolation.

The detector supports a subset of [Sigma](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) syntax. Each YAML file in `rules/` uses one `selection` map. All fields must match. When a field lists several values, any one value can match. For example, the critical shell rule checks both the executable path and the parent process name.

The `Image` and `ParentName` fields support case-insensitive literal matching and the `contains`, `startswith`, and `endswith` modifiers. Unsupported conditions and wildcards cause startup to fail. After editing a rule, restart the Python process or rebuild the Compose deployment with `docker compose up --build -d`.

## Automated response

### Webhook notifications

Each rule match creates a dashboard alert. To send notifications to another service, set `ALERT_WEBHOOK` to an HTTPS endpoint that accepts JSON. For Compose, add the setting to `.env` and run `docker compose up -d`.

The payload includes the alert ID, rule, severity, endpoint, receipt time, and techniques. Use the stable `Idempotency-Key` request header to recognize retries. Vigil marks delivery as **Failed** after six unsuccessful attempts.

### Microsoft Defender for Endpoint

Vigil simulates isolation by default. To enable full network isolation for selected machines, configure all three settings on the API.

| Setting | Required value |
| --- | --- |
| `ISOLATION` | `defender` |
| `DEFENDER_IDS` | A JSON object mapping enrolled endpoint names to verified 40-character Defender machine IDs |
| `DEFENDER_TOKEN` | An application access token with permission to [isolate machines](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine) and [read machine actions](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machineaction-object) |

Apply the settings with `docker compose up -d` or restart the standalone API. Refresh the token externally and apply the new value before it expires.

Vigil requests isolation for critical alerts on mapped machines when the event timestamp is within five minutes of the server clock. It checks pending actions until Defender reports a result. An **Unconfirmed** state means the outcome requires verification in Defender. An active, successful, or unconfirmed isolation job prevents duplicate requests for that machine.

To restore connectivity and allow future automatic isolation requests, follow these steps.

1. Release the machine in Defender.
2. Verify that the release completed and that no isolation action is pending.
3. Open the original Vigil alert and select **Confirm release in Defender** to record your verification.

Changing an alert's triage status affects only the investigation record.

## Deployment and operations

### Using an existing Kafka broker

For a deployment without Docker, use a private Kafka broker and Python 3.11 or later. Run the following steps from the project folder.

1. Create a virtual environment with `python -m venv .venv`. Use `python3` on macOS or Linux if needed.
2. Activate the environment with `.\.venv\Scripts\Activate.ps1` in PowerShell or `. .venv/bin/activate` in Bash. Run `python -m pip install -r requirements.txt`.
3. Set `ANALYST_KEY`, `AGENT_KEYS`, and `ISOLATION` in the environment of the process that starts the API. Use the values from [Configure the backend](#3-configure-the-backend). The standalone application reads these variables from its process environment. For `AGENT_KEYS`, supply the JSON object without the outer dotenv single quotes.
4. Set `KAFKA_BOOTSTRAP` to the broker address. Enable topic creation or create `edr.process.v1` in advance. Set `EDR_DB` to a persistent database path if you want to change the default `edr.db`.
5. Start a single worker with `uvicorn app:app --host 127.0.0.1 --port 8000 --workers 1`. Once startup completes, open the [dashboard](http://127.0.0.1:8000/) and enter the analyst key. Press **Ctrl+C** in the terminal to stop the server.

### Storage and service health

The supplied configuration uses one broker and one application worker for development. The consumer group is `edr-ledger-v1`. Vigil saves each event, its alerts, and any response jobs in one database transaction before committing the Kafka offset. Restore the SQLite database and consumer offsets together during recovery. The dispatcher resumes queued jobs on restart.

| Component | Behavior |
| --- | --- |
| Dashboard | Refreshes every two seconds. Totals and filters cover the latest 200 alerts. **Events** displays the latest 100 executions. |
| Activity charts | Count events by receipt time across 60 one-minute intervals. Endpoint totals use the same window. |
| SQLite | Retains records until you remove them. Plan disk capacity for the expected event volume. The `rejected` table records Kafka offsets for malformed messages. |
| `GET /health` | Reports worker status and returns HTTP 503 if the consumer or dispatcher stops. Check Kafka connectivity separately. |

### Sensor coverage

The BCC probe pairs `execve` entry and return events by thread ID. For successful executions, it records the requested filename, user ID, process ID, and parent process name. It omits command-line arguments. The timestamp reflects when the sensor receives the event from the kernel buffer.

Coverage can be reduced by relative paths, renamed binaries, truncated parent names, `execveat`, thread ID changes, parent process changes, and paths of 255 bytes or more. The sender retries temporary failures with the original event ID. The kernel buffers and the sensor's 8,192-record queue can overflow under load. Check the sensor's error output for dropped events. Restarting the sensor clears its in-memory queue.

## Tests and validation

With the project's Python environment active and dependencies installed, run the test suite from the project folder.

```sh
python -m unittest -v
```

The integration test runs when `TEST_KAFKA` contains the address of a fresh, disposable Kafka broker. It uses the application's consumer group and requires an empty topic.

The Python backend and Kafka integration were tested on Windows with Python 3.13 and Apache Kafka 4.4.0. Dashboard checks ran in headless Edge. Webhook and Defender tests used simulated services. The Linux eBPF probe, Docker Compose deployment, and live response integrations still require validation in their target environments.

## Development progress

**Vigil 2.0 · Five of five milestones implemented**

| Milestone | Status | Scope |
| --- | --- | --- |
| 1. Windows telemetry and backend | Complete · Dec 22, 2026 | Native Windows collection, authenticated live console, and persistent event history |
| 2. Detection and correlation | Complete · Dec 23, 2026 | 44 rules across Windows and Linux, six Windows correlation rules, and scoped exceptions |
| 3. Interactive SOC dashboard | Complete · Dec 24, 2026 | Risk and throughput charts, live filters, process tree, network map, file and registry activity, and sensor health |
| 4. Investigations, rules, threat intelligence and response | Complete · Dec 24, 2026 | Incident timelines, rule testing, ATT&CK coverage, local and optional external lookups, Windows actions and report exports |
| 5. Behavioral analytics, packaging and hardening | Implemented · Dec 25, 2026 | Isolation Forest, optional background service, x64 portable and MSI builds, session controls and release verification |

### What works in the development build

**Windows monitoring.** The local agent streams process relationships, network connections, system metrics, and available Windows event records through FastAPI and WebSockets. It watches Desktop and Downloads activity and selected startup registry keys. The console shows which sources are active, unavailable, or restricted. Live mode runs without Docker or Kafka. Sample data stays in a separate preview.

**Local security and history.** Vigil stores events and alerts in SQLite. Local accounts use Argon2id password hashing, revocable sessions, and administrator or analyst permissions. Administrators can review the audit log and configure retention.

**Detection and correlation.** The build includes 36 Windows and 8 Linux Sigma-style rules with severity and MITRE ATT&CK mappings. Six of the Windows rules combine events over time to identify repeated sign-in failures, a successful sign-in after failures, privileged remote sessions, rapid document changes, connections to many ports, and unusually high DNS query volume. Analysts can inspect the events behind each match. Administrators can suppress recurring matches while preserving the underlying telemetry.

**Interactive SOC dashboard.** The Windows console now opens with a 24-hour risk score, event throughput, rule severity totals, recent alerts and sensor coverage. Analysts can pause the live display, inspect individual events, trace parent and child processes, and filter sockets by selecting nodes on the network map. Separate views show file and registry activity and per-source diagnostics. Dark and light themes are available on desktop and narrow screens.

**Investigations and rules.** Related alerts now open in an incident timeline with their contributing events, process context, ATT&CK mappings and investigation history. Administrators can record findings, resolve a case or mark it as a false positive. The rule library includes a coverage heatmap, enable and disable controls, a Sigma-style YAML editor and an isolated replay tester. Incident reports are available in JSON, HTML and PDF.

**Threat intelligence and response.** Local lookups use observed hashes, DNS history, address labels and YARA. Optional provider connections support VirusTotal, AbuseIPDB, URLhaus and MalwareBazaar. The Response Center supports administrator approvals, per-rule automation and an audit history. Available Windows actions include desktop notifications, process termination, outbound IP blocking, Defender quick scans and reversible file quarantine.

**Behavioral analytics.** Vigil learns from process starts, new remote sockets, CPU, memory and disk utilization on one PC. After 30 usable ten-second intervals, the model scores each new interval against earlier observations. Analysts can compare flagged measurements with previous medians and open the corresponding events. Behavioral flags are advisory and cannot trigger Windows actions.

**Packaging and hardening.** The development build includes an x64 portable ZIP and MSI installer, a separate monitor-only Windows service mode and a release verification script. Session limits, persisted sign-in throttling, browser access checks and session revocation complement the existing local authentication and audit log.

### Validation and limits

The latest run passed 71 automated tests on Windows, including the four separate backend detection tests. Edge checks covered account roles, rule editing, incident review, report downloads, live behavioral intervals and review of flagged activity. A controlled process triggered a custom rule. Earlier checks verified case persistence, a local YARA scan and the approval workflow.

The extracted MSI and portable ZIP contained 785 matching application files. The packaged executable collected live telemetry, displayed a score after learning from this PC and restored the baseline after restart. Service tests exercised the loopback host and simulated registration, rollback and stop handling. Machine-wide installation, service registration at boot, upgrades and removal still require validation on a dedicated test machine. The packages are unsigned.

The Windows tests terminated a disposable child process and quarantined and restored a temporary file. Firewall, Defender and desktop notification tests used simulated Windows calls. External provider tests used simulated replies. Live provider accounts, firewall changes, Defender scans and notification delivery remain unverified.

IP scope is available offline. Country and reputation labels require a local lookup file. DNS cache matches are possible names for an address and cannot establish which domain a process used.

New installations start in **Monitor**. **Assisted** requires administrator approval. **Automatic** runs only explicitly assigned rule actions. Some process details and Security log events require additional privileges. Sysmon coverage depends on installation and configuration. Snapshots can miss short-lived activity. The live checks covered a standard Windows account, and the rule tests do not establish detection accuracy across other environments.

## Roadmap

All five planned milestones are implemented in the Windows development build. Release validation remains open for machine-wide deployment, Windows service lifecycle testing, elevated response actions and real provider accounts.

Further work includes signed releases, broader sensor coverage, durable buffering during interruptions and management of multiple endpoints. Behavioral thresholds need evaluation across representative workloads before operational use.

## License

This project uses the [GNU General Public License v3.0](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/main/LICENSE).
