# Vigil 2.0 Windows architecture

The Windows application runs a single collector, writer, local FastAPI server and browser console on one PC. The desktop and optional service instances use separate accounts, SQLite databases, ports and Windows identities. The Kafka backend for Linux remains a separate program.

```mermaid
flowchart LR
    A[Windows sensors] --> B[Bounded queue]
    B --> C[SQLite transaction]
    R[Enabled rules and exceptions] --> C
    C --> D[Events and severity]
    C --> E[Alerts and incidents]
    C --> F[Response requests]
    C --> G[WebSocket updates]
    D --> H[Behavior windows]
    H --> G
    E --> I[Reports]
    G --> J[Local browser]
    J --> K[Authenticated API]
    K --> R
    K --> I
    K --> L[Local intelligence]
    L -. Confirmed indicator lookup .-> M[Optional providers]
    K --> F
    F --> N[Desktop response worker]
```

## Collection and storage

- [Launcher](../run_windows.py) acquires a per-database lock and binds to IPv4 loopback. Source mode prepares the Windows environment. The frozen executable uses embedded dependencies.
- [Agent](../vigil_windows/agent.py) supervises independent collectors. Snapshots cover process identity, sockets, system utilization and selected registry keys. Event subscriptions, WMI, local directory notifications and background image inspection supplement them when available.
- [Stream](../vigil_windows/app.py) drains up to 256 records per batch from a 16,384-entry queue. A failed database write keeps the batch for retry. Overflow counts are visible to operators. Memory queues do not survive a crash.
- [Storage](../vigil_windows/storage.py) uses SQLite WAL, foreign keys, migrations, indexed history and hourly retention. Each batch commits events, correlation state, detections, case links and action requests before the server sends live updates. Slow subscribers reconnect and reload. The events API supports replay by ID.
- [Rule engine](../vigil_windows/engine.py) and [policy library](../vigil_windows/policies.py) evaluate enabled Windows selections and time windows. The editor replays rules in a separate in-memory database. Testing cannot enqueue actions.

## Behavioral analysis

[Behavior](../vigil_windows/behavior.py) derives a vector from each closed ten-second interval of stored observations. Process starts come from process snapshots, new remote sockets from socket observations, and resource means from the system sampler. Startup inventories and duplicate observations from other channels are excluded. A remote socket count describes observations, not the number of packets or proven outbound requests.

A window needs four distinct seconds of resource readings. Loss, insufficient samples or unavailable required sensors exclude a window from training. A long suspension skips the gap. The scorer waits for the writer queue to drain and allows one second for late arrivals. It does not retroactively rescore late data.

The first 30 usable windows form the initial baseline. Each following observation is scored against up to 720 earlier accepted windows. Training uses 48 deterministic randomized isolation trees with samples of up to 128 rows. Each split selects a varying feature and a threshold uniformly within its observed range. Shorter paths indicate unusual observations. The normalized score uses the expected residual path length at each leaf. See the [Isolation Forest algorithm overview](https://scikit-learn.org/stable/modules/outlier_detection.html#isolation-forest).

An increase must exceed the larger of six scaled median absolute deviations and a minimum difference. The minimum increases are five process starts, twelve remote sockets, twenty CPU percentage points, six memory percentage points or two disk percentage points. A score of 0.62 or higher with a qualifying increase raises a flag. An increase at least twice its limit can also flag a large change when a constant feature cannot be split. The console distinguishes these two reasons.

Flagged windows remain outside training even when reviewed. A reset removes the model history and flags without deleting raw events, rule detections or investigation notes. Training rebuilds from numeric rows after restart. The application does not deserialize executable models. These thresholds are engineering defaults. The model has not been validated on a representative fleet and its score is not a probability of compromise.

## Trust boundaries

- Local accounts use Argon2id, revocable sessions and role checks. The API enforces the configured host and origin, bounded request sizes, same-origin browser access and session validation for WebSockets. Disabling an account revokes its sessions. The administrator can also end other sessions for their current account.
- [Investigation timelines](../vigil_windows/investigations.py) distinguish contributing evidence, related process context, analyst notes and action results. Report downloads are audited. [Intelligence](../vigil_windows/intelligence.py) looks up indicators locally by default and protects configured keys with Windows DPAPI. External queries require an administrator decision.
- [Desktop responses](../vigil_windows/response.py) require an incident and an evidence-derived target. The [Windows adapter](../vigil_windows/windows_actions.py) validates process identity or file fingerprints before acting. Monitor is the initial mode. Restart interrupts unfinished executions instead of retrying them blindly. A behavioral score has no path to this worker.
- The optional [service](../vigil_windows/service.py) runs as LocalService, binds to port 8788 and disables the response worker. It uses a separate service SID and protected data folder. Its Windows profile and registry context differ from the interactive user. See [Microsoft's LocalService documentation](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) and [service isolation guidance](https://learn.microsoft.com/en-us/windows/win32/services/service-changes-for-windows-vista).
- The database, quarantine folder and exported evidence can contain sensitive information. Database content is not encrypted by Vigil. The collector cannot protect itself against a privileged local attacker.

## Build and verification

[Build script](../scripts/build_windows.py) creates a [PyInstaller one-folder distribution](https://pyinstaller.org/en/stable/operating-mode.html#bundling-to-one-folder), a portable ZIP and a WiX MSI. The MSI copies files under Program Files and adds a Start menu shortcut. Background service registration is a separate explicit operation.

[Release verification](../scripts/verify_windows_release.py) validates checksums, compares an [administrative MSI image](https://learn.microsoft.com/en-us/windows/win32/msi/administrative-installation) against the extracted portable bundle and runs the packaged application with a temporary database and Edge. This check leaves Windows service registration and the machine-wide application installation untouched. Packaging is unsigned. Compare hashes from a trusted source and verify the publisher separately.

[Local benchmark](../scripts/benchmark_windows.py) measures deterministic generated data with a temporary database. Timing numbers vary by machine. Use a dedicated Windows test host for elevated service, Defender, firewall, installation, upgrade and uninstall testing.
