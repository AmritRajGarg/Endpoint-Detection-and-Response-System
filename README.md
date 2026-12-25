# Vigil | Endpoint Detection and Response

Vigil monitors live endpoint activity, correlates suspicious events and helps analysts investigate alerts. The Windows app runs on one PC and stores its data locally in SQLite. The separate Linux backend uses eBPF, FastAPI and Kafka. Both support rule-based detection and MITRE ATT&CK mapping.

**Vigil 2.0.0** · [Windows installer (x64)](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64.msi) · [Portable ZIP (x64)](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64-portable.zip) · [Source ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/tags/v2.0.0.zip) · [SHA-256 checksums](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/SHA256SUMS.txt) · [Release notes](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/tag/v2.0.0)

## Start Vigil on Windows

For a first run, use the **portable ZIP**. Both Windows packages include Python and the dashboard. You can run them without installing Python, Docker or Kafka.

### 1. Download a package

| Download | When to choose it | How to start |
| --- | --- | --- |
| [Portable ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64-portable.zip) | Run Vigil from a folder on x64 Windows. | Save the ZIP, right-click it and choose **Extract All**. Select a folder under **Documents**. Open the extracted `Vigil` folder and double-click `Vigil.exe`. Keep the `_internal` folder beside it. |
| [MSI installer](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64.msi) | Install Vigil on x64 Windows with a Start menu shortcut. | Save and open the MSI. Approve installation with a Windows administrator account. Open **Vigil** from the Start menu. The [background service](#optional-background-service) is a separate, optional step. |
| [Source ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/tags/v2.0.0.zip) | Run or modify the code with Python 3.11 or later. | [Extract the project](#download-the-source-project) and follow [Install and start](#install-and-start). |

**Before you run the download** — The Windows packages are unsigned. Download them from the [official release](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/tag/v2.0.0) and compare the file hash with [SHA256SUMS.txt](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/SHA256SUMS.txt). In the download folder, open PowerShell and run the command for your file. If the hash differs, discard the file.

```powershell
# Portable ZIP
Get-FileHash .\Vigil-2.0.0-x64-portable.zip -Algorithm SHA256

# MSI installer
Get-FileHash .\Vigil-2.0.0-x64.msi -Algorithm SHA256
```

**Upgrading** — Stop Vigil and back up `%LOCALAPPDATA%\Vigil` first. Desktop builds share this folder and upgrade its database automatically. The optional service uses a separate database and account.

### 2. Sign in and check live activity

1. On first launch, create a local Vigil administrator account in the terminal. Enter a username and type a password of 12–256 characters twice. The terminal hides your password as you type. Returning users can sign in with their existing Vigil account.
2. Keep the terminal open. When the browser opens, sign in at [127.0.0.1:8787](http://127.0.0.1:8787/). The desktop app starts in **Monitor** mode on new installations.
3. In **Overview**, check for the **Live** indicator and your computer name. Open Notepad and search for `notepad.exe` in **Processes**. Check **Sensor health** for any permissions or optional sensors your PC is missing.
4. Open **Behavior analytics**. The first baseline needs 30 usable ten-second intervals, usually about five minutes. Select a bar to inspect its events. A flag calls for analyst review and cannot trigger a Windows action.

### 3. Stop or restart Vigil

Press **Ctrl+C** in the terminal to stop the desktop app. Closing the browser leaves the collector running. To restart, open `Vigil.exe` or the installed Start menu shortcut again. Stop the running copy before switching packages.

## Quick start

[Development progress](#development-progress) · [SOC dashboard](#using-the-soc-dashboard) · [Behavior analytics](#behavior-analytics) · [Windows service](#optional-background-service) · [Architecture](docs/windows-architecture.md) · [Investigations and response](#windows-investigations-and-response) · [Windows detections](#windows-detections-and-correlation) · [Roadmap](#roadmap)

For either demo or the Linux backend, [download and extract the source](#download-the-source-project) first. Both demos use sample data and run without Docker or an analyst key.

| Mode | Requirements | What you can do |
| --- | --- | --- |
| [Windows live monitoring](#start-vigil-on-windows) | x64 Windows for the packaged build, or Windows with Python 3.11+ for source | Explore live events, detections, process trees and network connections without Docker or Kafka. |
| [Offline dashboard](#offline-dashboard) | Web browser | Explore sample alerts and try the investigation workflow. |
| [Python demo](#python-demo) | Python 3.11 or later | Run FastAPI and the detection engine against simulated activity. |
| [Full backend](#full-backend) | Docker Compose or [an existing Kafka broker](#using-an-existing-kafka-broker) | Ingest events, store alerts, and configure response actions. |

For Linux monitoring, start the full backend and [connect a Linux sensor](#live-linux-monitoring) on each host.

### Download the source project

1. Download the [Vigil 2.0.0 source ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/tags/v2.0.0.zip) and save it in **Downloads**.
2. Extract the archive using the instructions for your operating system.

   | Operating system | How to extract the ZIP |
   | --- | --- |
   | Windows | Right-click the ZIP, select **Extract All**, choose a destination under **Documents**, and click **Extract**. |
   | macOS | Double-click the ZIP in Finder. |
   | Linux | Right-click the ZIP in the file manager and select **Extract Here**. |

3. Open the extracted folder and look for `run_windows.py`, `dashboard.html`, `Start demo.cmd`, `app.py`, `compose.yaml` and `rules/`. This is the **project folder**. GitHub names it `Endpoint-Detection-and-Response-System-2.0.0`. Keep all its files together.

## Windows live monitoring

The desktop launcher starts the local sensor, FastAPI server and response worker. New installations use **Monitor** mode. The following instructions apply to the source package and require Python 3.11 or newer. The first run downloads packages from PyPI.

### Install and start

1. Extract the project to a writable local folder. [Open PowerShell in that folder](#open-a-terminal) as a standard user.
2. Run `py -3 --version`. If necessary, install [Python for Windows](https://www.python.org/downloads/windows/) with the Python launcher and reopen PowerShell.
3. Run this command to set up the environment and start monitoring.

```powershell
py -3 run_windows.py
```

The launcher installs Windows dependencies into `.venv-windows`. On the first run, choose a local administrator username and enter a password of 12–256 characters twice. Password input is hidden. A Vigil administrator manages local users and retention. The Windows account that launches the server determines sensor permissions.

Keep the terminal open. When the server is ready, the browser opens [Vigil on this computer](http://127.0.0.1:8787/). Sign in with the credentials you just created. To use a different port or skip automatic browser launch, run `py -3 run_windows.py --port 8789 --no-browser` and open the address printed in PowerShell. Only one collector can use a given data directory at a time.

For a manual installation or a dependency repair, run these commands from the project folder.

```powershell
py -3 -m venv .venv-windows
.\.venv-windows\Scripts\python.exe -m pip install -r requirements-windows.txt
.\.venv-windows\Scripts\python.exe run_windows.py
```

### Verify live data

1. Check **Overview** for your computer name, the **Live** indicator and changing CPU readings. Select the sensor badge to check source permissions and Windows privileges.
2. Open a second PowerShell window and run the commands below. They start a harmless child process that waits for 30 seconds and print its process ID.

```powershell
$sample = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 30' -WindowStyle Hidden -PassThru
$sample.Id
```

3. In **Processes**, search for that ID and select the row. Check the parent PID, path, user, and available command line. SHA-256 and signature results appear after background inspection.
4. In **Live monitoring**, select **Process** and search for the same ID. Look for the start and exit records. **Pause** freezes the displayed table while collection continues. **Load older** pauses the stream and retrieves more history. Search applies to loaded rows.
5. In **Network activity**, search for `8787` to find the local connection to Vigil. To check file monitoring, save a new text file in a folder listed under **Sensor health → Folders**. Open **File & registry** and search for its name.
6. Press **Ctrl+C** in the original server window. Restart with `py -3 run_windows.py`. Use **Load older** or the events API to retrieve records from the previous run.

**Open demo** launches the synthetic browser preview in a separate tab. It writes no records to the Windows database. Close the preview to return to [live Windows detections](#windows-detections-and-correlation).

### Using the SOC dashboard

The Windows console opens on **Overview**. Use the sun or moon button in the header to change the theme. On a narrow screen, open the menu in the upper left to switch views.

| View | What to try |
| --- | --- |
| **Overview** | Switch between 1 minute, 5 minutes and 1 hour of telemetry. Hover over the chart for bucket counts. Select a severity to open matching rule alerts from the last 24 hours, or choose **Critical** under **Recent alerts**. |
| **Live monitoring** | Filter by category and severity. Select a row to inspect the full event. **Info** means no detection was attached to that observation. A triggering event takes the highest severity of its rule matches. Defender detections 1006 and 1116 are critical. |
| **Processes** | Expand a branch, or search by process name or PID to reveal its ancestors. Select a row to inspect the command line, owner and signature, copy an available SHA-256 hash, or find related events and sockets. Windows can reuse PIDs, so check the event time before attributing historical records. |
| **Network activity** | Filter by TCP, UDP or connection state. Select a process or remote destination on the map to narrow the table. The map shows up to six process–destination pairs ranked by socket count. The table also includes listening and unconnected sockets. |
| **File & registry** | Review observed changes under monitored folders and startup keys. Filter by **File** or **Registry** and open a record for its path, action and source. |
| **Sensor health** | Check the Windows privilege level, source diagnostics, latest event times, queued events and losses. The badge beside the page title opens this view from any page. |

**Reading the numbers.** Events per second is the mean over the last ten completed seconds. Each chart uses 60 completed intervals. A startup inventory can produce a large initial spike. The severity chart counts rule alerts. Selecting **Endpoint risk** shows the calculation for the past 24 hours. The highest severity sets the base score of 5 for low, 25 for medium, 55 for high or 85 for critical. Each additional distinct rule adds 5, up to 15 extra points. Native Defender detections together count as one critical signal. With no signals, the score is zero. This score helps prioritize review. It does not measure the probability of compromise.

**Searching history.** Search narrows the records currently loaded in your browser. The live table keeps up to 500 rows. **Load older** pauses updates while it retrieves additional pages. **Resume** returns to the latest results. After reconnecting, Vigil reloads the current view. Use history for events that occurred during an interruption.

**Network context.** IP scope is calculated locally. DNS names come from the Windows cache and are possible matches only. They cannot prove which domain a process contacted. To add your own country and reputation labels, save a UTF-8 CSV named `network-context.csv` beside `vigil.db` and restart Vigil. Use exactly the header `network,country,reputation`, then one IP address or CIDR network per row followed by its two labels. The most specific network wins. Unmatched addresses show **Unknown** and **Unrated**. The network map runs offline. Optional [threat intelligence](#check-threat-intelligence) queries are separate.

### Behavior analytics

The dashboard compares each completed ten-second interval against previous observations from this PC. Select a measurement to switch between process starts, new remote sockets, CPU, memory and disk usage. Select a bar or a flagged interval to compare readings with the baseline, then choose **View events** to inspect the matching time range.

- **Learning** collects 30 usable intervals. Counts exclude the initial process and socket inventory. An interval with insufficient measurements, known queue loss or unavailable required sensors is marked **Incomplete**.
- **Ready** uses a local 48-tree Isolation Forest trained on up to 720 previous accepted windows. A high score must coincide with a meaningful increase to raise a flag. A separate median-based check handles unusually large increases when the previous baseline was flat.
- **Flagged** means an interval merits investigation. Behavioral flags do not trigger Windows actions, change the rule-based endpoint risk score or enter the training history. Mark a flag reviewed to record the decision.
- **Reset baseline** clears behavioral windows and flags. Existing raw events, alerts and cases remain available. Use this administrator control after a lasting change in workload.

The [Windows architecture guide](docs/windows-architecture.md) describes measurements, thresholds, retention, permissions and the build pipeline. The defaults need validation on representative workloads before using the score for operational decisions.

### Optional background service

The MSI installs the program files. Register the background service separately only if this PC should continue monitoring after sign-out or restart. Open **PowerShell as Administrator** and run the following commands from the installed location.

```powershell
Set-Location "$env:ProgramFiles\Vigil"
.\Vigil.exe --install-service
Get-Service -Name VigilEndpoint
```

Create a separate Vigil administrator account when prompted. Once the service is running, open [127.0.0.1:8788](http://127.0.0.1:8788/) on the same machine. The service starts automatically on subsequent boots and stores its database under `%ProgramData%\VigilEndpoint`.

The service runs as [LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) in **Monitor** mode. The service session has its own registry profile and no interactive user's Desktop or Downloads watcher. Event channels and process details depend on service permissions. Use the desktop application for interactive folder monitoring and Windows response actions. Running both collectors duplicates some work and creates two independent histories.

```powershell
Stop-Service -Name VigilEndpoint
Start-Service -Name VigilEndpoint
```

To remove the service, run `& "$env:ProgramFiles\Vigil\Vigil.exe" --remove-service` from an administrator PowerShell window. To remove the installed application, open **Settings → Apps → Installed apps → Vigil → Uninstall**. The data folders are retained.

### Build and verify the Windows packages

These steps are for developers rebuilding from source. The tested environment used x64 Python 3.13 on Windows 11. Run the commands in the [project folder](#download-the-source-project). Building the MSI also needs the .NET runtime and network access for the hash-checked WiX tool package. Use `--portable-only` to skip that step.

```powershell
py -3 -m venv .venv-windows
.\.venv-windows\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv-windows\Scripts\python.exe scripts\build_windows.py
```

The build writes a portable ZIP, MSI and checksums to `dist-windows`. To check the artifacts, use a PC with Microsoft Edge installed.

```powershell
.\.venv-windows\Scripts\python.exe -m pip install playwright
.\.venv-windows\Scripts\python.exe scripts\verify_windows_release.py
.\.venv-windows\Scripts\python.exe scripts\benchmark_windows.py
```

The release check compares extracted package contents and launches a temporary instance of the packaged executable. It reads live local telemetry and deletes the temporary test database afterwards. The separate benchmark uses generated data. No background service is registered by these checks.

### Windows sensor coverage

| Source | What Vigil collects |
| --- | --- |
| Processes | Snapshots of running executables with PID, parent identity, creation time, account, and accessible command lines. Windows Management Instrumentation (WMI) start and stop notifications supplement snapshots when permitted. |
| System | CPU usage, RAM usage and available bytes, and system volume usage and free bytes. |
| Connections | TCP and UDP sockets for IPv4 and IPv6, local and remote endpoints, owning process, and available connection state. |
| DNS | DNS Client and Sysmon events when available. The separate DNS cache reader samples Windows cache entries approximately every 15 seconds. Cache entries do not identify the requesting process or count repeated queries. |
| Files and registry | Directory notifications for local Desktop and Downloads folders. Registry snapshots cover Run, RunOnce, and policy Run entries. Registry data is hashed. Sysmon can provide broader file and registry coverage. |
| Authentication | New Security and Windows session events, subject to channel permissions and Windows auditing settings. |
| Microsoft Defender | New scan, threat detection, remediation, and protection configuration events from the Defender Operational channel. Events 1006 and 1116 also push a threat notification to the open live console. |
| Executable inspection | SHA-256 and embedded Authenticode status for accessible local executable files up to 512 MiB. Results are cached by path and rechecked periodically. Offline signature checks exclude online revocation checks and separate catalog signatures. |

Snapshots can miss short-lived activity. Protected processes may hide metadata. Multiple sources can observe the same activity. The event source column identifies each observation. Event subscriptions begin when the collector starts. A quiet channel can have zero events even when it is active.

**Sensor health** distinguishes active, degraded, disabled, missing, and access-denied sources. To retry with more Windows privileges, stop Vigil and relaunch from an Administrator PowerShell window under the same Windows account. Vigil checks available sources at launch and leaves Windows audit policy and log configuration under your control. [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) is optional.

### Local security and storage

- The server listens on `127.0.0.1`. Passwords use Argon2id. Sessions use random, revocable HttpOnly cookies with an eight-hour lifetime. Sign out to revoke a session. Each account retains up to eight sessions. Administrators can use **Settings → Sign out other sessions** to end their other sessions. Repeated failed sign-ins trigger a temporary limit that persists across restarts.
- In **Administration**, administrators can create analyst or administrator accounts, disable other accounts, and set retention from 1 to 365 days. Analysts can view telemetry. Administrators can also review the audit log.
- The local SQLite database is stored at `%LOCALAPPDATA%\Vigil\vigil.db`. It contains account records, event history, sessions, and audit data. Treat the database as sensitive. Process arguments, file paths, and DNS data can contain private information even with common credential patterns redacted.
- The database uses WAL mode, automatic schema migrations, batched writes, and hourly cleanup. The default history window is 14 days. The collector also runs cleanup at startup. The sensor panel shows queued and dropped event counts. A full memory queue or abrupt termination can lose pending observations.

### Windows API

Sign in with `POST /api/login` using JSON fields `name` and `password`. Send the returned session cookie with subsequent requests. State-changing requests use JSON, including an empty object for logout. WebSocket clients must supply the local server's exact origin and session cookie.

| Route | Purpose |
| --- | --- |
| `GET /health` | Confirm that the server is running in Windows mode. |
| `GET /api/me`, `POST /api/logout` | Check the active session or sign out. |
| `GET /api/health` | Read system metrics, privileges, collector state, and source health. |
| `GET /api/behavior` | Read recent ten-second intervals, baseline size, scores and review history. The live WebSocket signals new windows. |
| `POST /api/behavior/{start}/review`, `POST /api/behavior/reset` | Mark an interval reviewed or reset the baseline as an administrator. |
| `POST /api/sessions/revoke` | End other sessions for the current account. |
| `GET /api/overview?span=60` | Retrieve the 24-hour summary and 60 chart intervals. Supported spans are 60, 300 and 3600 seconds. |
| `GET /api/events` | Use `category=changes` for both file and registry activity. Filter by `category`, `severity`, `source`, `pid`, or Unix timestamps `start` and `end`. Page by event ID using `before` for older results or `after` for ascending replay. The maximum page size is 500. |
| `GET /api/processes`, `GET /api/network` | Retrieve current inventories. |
| `WS /ws` | Receive committed event batches and sensor heartbeats. Add `?view=processes` or `?view=network` for changing inventories, `?view=changes` for file and registry events, or `?view=overview&span=300` for five-minute charts. After a disconnect, clients can replay missed events using the last received ID. |
| `GET /api/audit`, `GET /api/users`, `POST /api/users`, `PATCH /api/users/{name}` | Review actions and manage local accounts as an administrator. |
| `GET /api/settings`, `PUT /api/settings` | Review or change retention as an administrator. |

### Run Windows tests

After installing the Windows dependencies, run the following command from the project folder to check local collection, authentication and streaming.

```powershell
.\.venv-windows\Scripts\python.exe -m unittest -v test_windows
```

For an optional browser check, use a PC with Microsoft Edge installed. The following commands add Playwright to the local Python environment and run the console with temporary test records and an isolated account. Your live database stays separate.

```powershell
.\.venv-windows\Scripts\python.exe -m pip install playwright
.\.venv-windows\Scripts\python.exe verify_dashboard.py
```

The [complete test command](#api-and-tests) also covers detection rules, database upgrades and dashboard calculations.

## Windows detections and correlation

The local collector evaluates enabled rules as events arrive. There are 36 built-in Sigma-style Windows rules. Open **Detection rules** to search by title, tactic or technique. Open **Alerts** to inspect a match, then expand its supporting events. In Monitor mode, Windows alerts are recorded for review. See [Configure response](#configure-response) to enable actions.

### Verify a detection

Keep Vigil running and open **Alerts**. In another PowerShell terminal, launch a child process that waits for 15 seconds.

```powershell
$check = Start-Process powershell.exe -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-Command', 'Start-Sleep -Seconds 15' -PassThru
$check.Id
```

Search for the printed process ID. On a machine with readable process arguments, the expected alert is **Hidden PowerShell window requested** (`ps-hidden`, medium, [T1059.001](https://attack.mitre.org/techniques/T1059/001/)). Check its source and command line. This example shows how legitimate activity can match a rule.

### Correlation windows

Six rules combine multiple observations. Windows uses a single local endpoint database. Time windows, groups and thresholds are additional Vigil fields in [the Windows rule pack](vigil_windows/rules.yml).

| Signal | Group | Threshold |
| --- | --- | --- |
| Failed logons | Account and origin | 5 failures in 120 seconds |
| Success after failures | Account and origin | 5 failures in the preceding 300 seconds, followed by success |
| Privileged remote session | Windows logon ID | Remote interactive logon followed by special privileges within 30 seconds |
| Document write burst | Directory and sensor source | 20 distinct document paths in 15 seconds |
| Port discovery | Process instance and remote address | 12 distinct ports in 30 seconds |
| DNS activity | Sysmon process GUID | 50 distinct names in 30 seconds |

Vigil uses collector timestamps and observation order. It records events, correlation state and alerts in the same SQLite transaction before streaming updates. A correlation emits once per group per window. Repeated single-process matches for the same rule, PID and executable name are suppressed for three seconds. Review rapid writes alongside process activity to distinguish routine bulk edits from possible encryption.

Authentication, group membership, service installation and task audit records depend on access to the Security log and enabled audit policies. DNS bursts require Sysmon query events. Unavailable command lines, short-lived processes and sampling gaps can reduce coverage. The Security log parser excludes process arguments. Process snapshots and supported Sysmon records supply command lines with best-effort credential redaction.

### Manage exceptions

Administrators can open an alert, select a field such as **Image** or **Directory**, enter a reason and choose **Save exception**. Choose the narrowest relevant field. A **Name** exception applies to every path with that executable name. Remove exceptions under **Administration → Rule exceptions**.

Windows exceptions match one rule and one exact, case-insensitive field value. They preserve raw events and prior alerts. Changing an exception resets pending correlation evidence for that rule. Vigil audits changes. Analysts have read-only access to alerts and evidence.

### API and tests

- `GET /api/rules` lists Windows detection metadata. `GET /api/alerts?limit=100` returns the latest matches. Use `before` to page by alert ID, `severity` to narrow results and `start` for a Unix timestamp lower bound.
- `GET /api/alerts/{id}/evidence` returns the retained source events. The authenticated WebSocket sends `detections` packets after commit. Native Defender notifications use the separate `alert` packet.
- Administrators can list or add exceptions at `/api/allowlist` with GET or POST. A JSON entry contains `rule`, `field`, `value` and `reason`. Send DELETE with an empty JSON object to `/api/allowlist/{id}` to remove one.

After installing the source dependencies, run the Windows and backend detection suites from the project folder. The response tests create and terminate their own child process and move a disposable file in a temporary directory.

```powershell
.\.venv-windows\Scripts\python.exe -m unittest -v test_behavior test_operations test_dashboard test_correlation test_windows test_detection
```

## Windows investigations and response

Start with [Windows live monitoring](#windows-live-monitoring). Vigil starts in **Monitor** on a new installation. The selected mode persists across restarts. The Windows account determines which system actions are available. A Vigil administrator manages the response policy, decisions, investigation notes, API keys and rules. Analysts can read evidence, check local intelligence and export reports.

### Investigate an alert

1. Open **Alerts**, select a detection and choose **Open incident**. You can also open **Incidents** and select a case number.
2. Expand an entry in **Evidence timeline** to inspect its source record, timestamp and fields. Alert entries include the matching rule, severity, ATT&CK mapping and contributing event IDs. **Context** highlights nearby observations with the same PID and process start time, within one minute before or after the evidence window.
3. As a Vigil administrator, select **Investigating**, record what you found and save. Add a reason to close a case as **Resolved** or **False Positive**. Reopen a closed case by moving it back to **Investigating**. Marking a false positive leaves the rule active. Use a [scoped exception](#manage-exceptions) if future matches should be suppressed.
4. Select **JSON**, **HTML** or **PDF** to download the incident, its timeline and response outcomes. The reports can include sensitive paths, command lines and account names. Store and share them accordingly.

Vigil groups alerts on this PC when they share an observed process instance or, when that information is unavailable, a matching process GUID, account, directory, remote address, registry key, image or rule/PID pair. A gap of more than 15 minutes or a closed incident starts a new group. Check the underlying events before concluding that grouped activity has the same cause. Retention can remove old evidence. Missing event IDs are listed in the incident.

### Test a rule without triggering an action

1. Open **Detection rules**. Each colored ATT&CK tile shows the number of enabled rules for a mapped technique. Choose a tile to filter the library. Coverage counts describe configured rules and do not measure detection accuracy.
2. Choose **Create rule** and select **Test rule**. The editable PowerShell example includes a matching sample. A successful test shows one match. Change the sample process name to `notepad.exe` and run the test again to see zero matches.
3. To check actual telemetry, clear the sample field and select **Test rule**. The tester replays up to 500 recent events of that category in a temporary database. It ignores exceptions and creates no live alerts or response requests.
4. Choose **Save rule**. New rules start disabled. Review the YAML and select **Disabled** to enable the rule. Use **Duplicate to edit** to adapt a built-in rule under a unique ID. Saving edited YAML clears the assigned action. Disabling a rule clears pending correlation state and cancels its waiting actions.

The editor supports Vigil's Windows Sigma-style subset. Use `id`, `title`, `level`, two ATT&CK `tags`, `logsource` and `detection`. A rule uses one `selection` and `condition: selection`. Supported string comparisons are exact, `contains`, `startswith` and `endswith`. A list matches any value by default, and `|all` requires every value. Wildcards and YAML aliases are rejected. The optional `correlation` block supports grouping, a time window, counts, distinct values and a follow-up selection. See the [Windows rule pack](vigil_windows/rules.yml) for examples.

### Check threat intelligence

- Open **Threat intelligence** and enter an IP, domain or SHA-256. **Check locally** reads the endpoint's observed image hashes, optional address labels, matching DNS observations from the latest 5,000 DNS records and previous lookup results.
- To check a file, select an observed hash and choose **Scan locally with YARA**. The file must still match the observed hash. Scans are limited to local, single-link files up to 64 MiB. The default rule identifies Windows PE headers. It is a file-type check, not a malware verdict. Administrators can replace it under **Settings**. [YARA includes are disabled and matching has a timeout](https://yara.readthedocs.io/en/stable/yarapython.html).
- For optional reputation checks, save a provider key in **Settings**. Keys are protected with [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata). The console shows only whether a key is configured. Use **Remove** to clear a saved key.
- Choose a provider and review the indicator before confirming. Vigil sends the selected indicator to that provider only when a fresh cached result is unavailable. The cache is fresh for six hours. No file contents are uploaded. Treat internal domains as private and check them locally.

| Provider | Supported lookup |
| --- | --- |
| [VirusTotal](https://docs.virustotal.com/reference/file-info) | SHA-256, [IP address](https://docs.virustotal.com/reference/ip-info) or [domain](https://docs.virustotal.com/reference/domain-info) |
| [AbuseIPDB](https://docs.abuseipdb.com/) | Public IP address |
| [URLhaus](https://urlhaus-api.abuse.ch/) | Domain or public IP address |
| [MalwareBazaar](https://bazaar.abuse.ch/api/) | SHA-256 metadata |

### Configure response

| Mode | Behavior |
| --- | --- |
| **Monitor** | Default for a new installation. Vigil records detections and keeps the response queue inactive. |
| **Assisted** | Manual requests and assigned rule actions wait for an administrator to approve or reject them. |
| **Automatic** | Only enabled rules with explicitly assigned actions run automatically. Manual requests still require approval. |

To try the approval flow safely, open **Response center**, select **Assisted** and confirm. Open an active incident, choose **Desktop notification** under a related alert and select **Request action**. Return to the queue, select **Review** and check the target. Choose **Reject** to test the workflow without executing anything, or **Approve and run** to submit the notification to Windows. The action number opens its outcome. Administrator decisions also appear in **Audit log**.

To assign an action, choose a mode first, then open **Detection rules**, select an enabled rule, choose an action and save the policy. Each rule can have one action. Changing modes clears all assignments and cancels waiting actions. Operations already underway can finish. Automatic requests skip initial inventories and stale observations. Rate limits apply. After an interrupted execution, verify the endpoint before taking further action.

| Action | Scope and recovery |
| --- | --- |
| Desktop notification | Submits an alert to the current Windows session. Windows notification settings control visibility. |
| Terminate process | Requires a live process snapshot. Vigil checks the PID, creation time, image and owner. Windows system paths and Vigil's own process chain are excluded. Termination can lose unsaved work and cannot be undone. |
| Block outbound IP | Creates a [Windows Firewall rule](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwrule) for one public remote IP. Requires an elevated Windows session. Choose **Unblock** to remove Vigil's rule. |
| Defender quick scan | Requests a [Microsoft Defender quick scan](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan). Requires Windows administrator privileges and an available Defender installation. Check Windows Security for findings. |
| Quarantine file | Moves a verified Desktop or Downloads file into the local `quarantine` folder beside the database under an inert filename. Requires a matching fingerprint, one local volume and a file up to 64 MiB. **Restore** checks the file and refuses to overwrite an occupied path. Quarantine is a reversible move, not a malware sandbox. |

Each operation can be requested once per alert. The response history retains block and quarantine records for recovery. Treat the database and quarantine folder as sensitive. Upgrading migrates the local database and groups retained alerts. A database upgraded by this version needs the matching Windows build.

### Investigation API

Use the session from the [Windows API](#windows-api). Administrator-only mutations are checked on the server.

| Route | Purpose |
| --- | --- |
| `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}` | List cases, reconstruct the retained timeline or save a review using the current revision. |
| `GET /api/incidents/{id}/report/{kind}` | Download `json`, `html` or `pdf`. |
| `POST /api/rules/test`, `PUT /api/rules/{id}` | Test a draft or change an enabled rule, custom definition or response assignment. |
| `GET /api/intel/recent`, `POST /api/intel`, `POST /api/intel/scan` | Check observed hashes, look up an indicator or run YARA on an observed image. |
| `GET /api/intel/settings`, `PUT /api/intel/settings/{provider}` | Review provider configuration or save a key or local YARA rules. |
| `GET /api/responses`, `POST /api/responses`, `PUT /api/responses/mode` | Read the queue, request an action by alert ID or change the operating mode. |
| `POST /api/responses/{id}/{decision}` | Approve, reject or reverse an eligible action using `approve`, `reject` or `undo`. |

## Offline dashboard

1. Double-click `dashboard.html` in the project folder. Choose Edge or Chrome if prompted.
2. Check that the header displays **Offline demo**.
3. Select an alert to review the evidence. Change its status to **Investigating**, click **Save status**, and use the status filter to find it again.
4. Explore **Endpoints**, **Events**, and **Rules** to see how the sample data relates to each alert.

The preview runs entirely in the browser. After download, it works offline without any installation. Refreshing the page resets the sample data and your changes. Close the tab to exit.

## Open a terminal

The Windows collector, Python demo, and full backend use commands that run from the project folder.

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
| GitHub displays HTML source | [Extract the ZIP](#download-the-source-project) and open the local `dashboard.html` file in a browser. |
| The Windows app closes immediately | Open PowerShell in the folder containing `Vigil.exe` and run `.\Vigil.exe` to read the message. For a portable copy, extract the entire ZIP and keep the `_internal` folder beside the executable. |
| The Windows dashboard does not open | Check that the terminal is still running and open the address it displays. If another program uses port 8787, run `.\Vigil.exe --port 8789` from the application folder. |
| The Windows Python demo closes immediately | [Run the demo launcher in PowerShell](#windows) to read the error. Check the Python version and internet connection. |
| The browser reports a refused connection | For the demo, use the address printed by the running Python server. For the full backend, run `docker compose ps` and `docker compose logs --tail=60 api kafka`. |
| Docker cannot reach the engine | Start Docker Desktop or the Linux Docker service, then retry `docker version`. |
| Compose cannot find its configuration | [Open a terminal](#open-a-terminal) in the folder containing `compose.yaml`. |
| Compose reports missing keys or an invalid agent map | Check the `.env` filename, JSON quotes, and distinct key values. Save your changes and run `docker compose up -d`. |
| Port 8000 is busy | Change the mapping in `compose.yaml` to `127.0.0.1:8001:8000` and run `docker compose up -d`. Use port 8001 for the browser and local sensor. The test inside the container still uses port 8000. |
| The dashboard rejects the analyst key | Copy the value of `ANALYST_KEY` from the backend's `.env` file. Apply recent configuration changes with `docker compose up -d`. |
| The backend shows no events | [Send a test event](#5-verify-event-ingestion). If it succeeds, check the sensor's endpoint name, key, and collector URL. |
| BCC fails to import or attach a probe | Check the system Python bindings, kernel headers, syscall tracepoints, and permission to load BPF programs. |

## Detection rules

Vigil includes eight experimental Linux process creation rules alongside the [36 Windows rules](#windows-detections-and-correlation). Each rule assigns a severity and maps observed behavior to a MITRE ATT&CK tactic and technique.

| Observed activity | Severity | ATT&CK |
| --- | --- | --- |
| Web server spawning a shell | Critical | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| Web server spawning curl or wget | High | [T1105](https://attack.mitre.org/techniques/T1105/) |
| Unshadow utility execution | High | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| Network configuration tools launched by a shell | Medium | [T1016](https://attack.mitre.org/techniques/T1016/) |
| Crontab execution | Low | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) |
| Web worker starting sudo | High | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| Web worker starting whoami | Medium | [T1033](https://attack.mitre.org/techniques/T1033/) |
| Web worker starting useradd | High | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |

For Linux exceptions, set `LINUX_ALLOWLIST` in the backend environment to a JSON array of objects with `rule_id` (the YAML UUID), `endpoint`, and `Image` (the full observed path). All three values must match exactly, including case. Restart the API or run `docker compose up -d` after changes. Matching events remain searchable and skip the corresponding alert and response jobs.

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

For Windows live monitoring, use the [Windows test commands](#api-and-tests). To test the separate Kafka backend, activate its Python environment, install `requirements.txt` and run the following command from the project folder.

```sh
python -m unittest -v test_detection test_pipeline
```

The integration test runs when `TEST_KAFKA` contains the address of a fresh, disposable Kafka broker. It uses the application's consumer group and requires an empty topic.

The Python backend and Kafka integration were tested on Windows with Python 3.13 and Apache Kafka 4.4.0. Dashboard checks ran in headless Edge. Webhook and Defender tests used simulated services. The Linux eBPF probe, Docker Compose deployment, and live response integrations still require validation in their target environments.

## Development progress

**[Vigil 2.0.0](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/tag/v2.0.0) · All five milestones implemented**

| Milestone | Status | Scope |
| --- | --- | --- |
| 1. Windows telemetry and backend | Complete · Dec 22, 2026 | Native Windows collection, authenticated live console, and persistent event history |
| 2. Detection and correlation | Complete · Dec 23, 2026 | 44 rules across Windows and Linux, six Windows correlation rules, and scoped exceptions |
| 3. Interactive SOC dashboard | Complete · Dec 24, 2026 | Risk and throughput charts, live filters, process tree, network map, file and registry activity, and sensor health |
| 4. Investigations, rules, threat intelligence and response | Complete · Dec 24, 2026 | Incident timelines, rule testing, ATT&CK coverage, local and optional external lookups, Windows actions and report exports |
| 5. Behavioral analytics, packaging and hardening | Complete · Dec 25, 2026 | Isolation Forest, optional background service, x64 portable and MSI builds, session controls and release verification |

### What Vigil 2.0.0 includes

**Windows monitoring.** The local agent streams process relationships, network connections, system metrics, and available Windows event records through FastAPI and WebSockets. It watches Desktop and Downloads activity and selected startup registry keys. The console shows which sources are active, unavailable, or restricted. Live mode runs without Docker or Kafka. Sample data stays in a separate preview.

**Local security and history.** Vigil stores events and alerts in SQLite. Local accounts use Argon2id password hashing, revocable sessions, and administrator or analyst permissions. Administrators can review the audit log and configure retention.

**Detection and correlation.** The build includes 36 Windows and 8 Linux Sigma-style rules with severity and MITRE ATT&CK mappings. Six of the Windows rules combine events over time to identify repeated sign-in failures, a successful sign-in after failures, privileged remote sessions, rapid document changes, connections to many ports, and unusually high DNS query volume. Analysts can inspect the events behind each match. Administrators can suppress recurring matches while preserving the underlying telemetry.

**Interactive SOC dashboard.** The Windows console now opens with a 24-hour risk score, event throughput, rule severity totals, recent alerts and sensor coverage. Analysts can pause the live display, inspect individual events, trace parent and child processes, and filter sockets by selecting nodes on the network map. Separate views show file and registry activity and per-source diagnostics. Dark and light themes are available on desktop and narrow screens.

**Investigations and rules.** Related alerts now open in an incident timeline with their contributing events, process context, ATT&CK mappings and investigation history. Administrators can record findings, resolve a case or mark it as a false positive. The rule library includes a coverage heatmap, enable and disable controls, a Sigma-style YAML editor and an isolated replay tester. Incident reports are available in JSON, HTML and PDF.

**Threat intelligence and response.** Local lookups use observed hashes, DNS history, address labels and YARA. Optional provider connections support VirusTotal, AbuseIPDB, URLhaus and MalwareBazaar. The Response Center supports administrator approvals, per-rule automation and an audit history. Available Windows actions include desktop notifications, process termination, outbound IP blocking, Defender quick scans and reversible file quarantine.

**Behavioral analytics.** Vigil learns from process starts, new remote sockets, CPU, memory and disk utilization on one PC. After 30 usable ten-second intervals, the model scores each new interval against earlier observations. Analysts can compare flagged measurements with previous medians and open the corresponding events. Behavioral flags are advisory and cannot trigger Windows actions.

**Packaging and hardening.** The [Windows release](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/tag/v2.0.0) includes an x64 portable ZIP and MSI installer, a separate monitor-only Windows service mode and a release verification script. Session limits, persisted sign-in throttling, browser access checks and session revocation complement the existing local authentication and audit log.

### Validation and limits

The latest run passed 71 automated tests on Windows, including the four separate backend detection tests. Edge checks covered account roles, rule editing, incident review, report downloads, live behavioral intervals and review of flagged activity. A controlled process triggered a custom rule. Earlier checks verified case persistence, a local YARA scan and the approval workflow.

The extracted MSI and portable ZIP contained 785 matching application files. The packaged executable collected live telemetry, displayed a score after learning from the test PC and restored the baseline after restart. Service tests exercised the loopback host and simulated registration, rollback and stop handling. Machine-wide installation, service registration at boot, upgrades and removal still require validation on a dedicated test machine. The packages are unsigned.

The Windows tests terminated a disposable child process and quarantined and restored a temporary file. Firewall, Defender and desktop notification tests used simulated Windows calls. External provider tests used simulated replies. Live provider accounts, firewall changes, Defender scans and notification delivery remain unverified.

IP scope is available offline. Country and reputation labels require a local lookup file. DNS cache matches are possible names for an address and cannot establish which domain a process used.

New installations start in **Monitor**. **Assisted** requires administrator approval. **Automatic** runs only explicitly assigned rule actions. Some process details and Security log events require additional privileges. Sysmon coverage depends on installation and configuration. Snapshots can miss short-lived activity. The live checks covered a standard Windows account, and the rule tests do not establish detection accuracy across other environments.

## Roadmap

Vigil 2.0.0 includes all five planned milestones. Further validation covers machine-wide deployment, Windows service lifecycle testing, elevated response actions and real provider accounts.

Further work includes signed releases, broader sensor coverage, durable buffering during interruptions and management of multiple endpoints. Behavioral thresholds need evaluation across representative workloads before operational use.

## License

This project uses the [GNU General Public License v3.0](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/main/LICENSE).
