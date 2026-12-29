# Vigil | Endpoint Detection and Response

Vigil monitors live activity on a Windows PC, groups related alerts into incidents and maps detections to MITRE ATT&CK. The browser dashboard runs locally and stores event history in SQLite. A separate Linux backend uses eBPF and Kafka.

## Start Vigil on Windows

Vigil 2.0.0 runs on x64 Windows. Both packages include Python and work without Docker or Kafka. The packages are unsigned. [Verify your download](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#1-download-a-package) against the [SHA-256 checksums](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/SHA256SUMS.txt) before running it.

| Download | How to launch |
| --- | --- |
| [Portable ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64-portable.zip) | Right-click the ZIP and select **Extract All**. Open the extracted `Vigil` folder and double-click `Vigil.exe`. Keep `_internal` beside it. |
| [MSI installer](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/download/v2.0.0/Vigil-2.0.0-x64.msi) | Run the MSI with Windows administrator approval, then open **Vigil** from the Start menu. |

### First launch

1. **Create your account.** At first launch, enter a local Vigil administrator username. Enter a password of 12–256 characters twice. The terminal hides the password as you type.
2. **Sign in.** Keep the terminal open and sign in when the browser opens at [127.0.0.1:8787](http://127.0.0.1:8787/).
3. **Check live activity.** Open Notepad, then search for `notepad.exe` under **Processes**. Check **Sensor health** for unavailable data sources or missing permissions.

To stop Vigil, press **Ctrl+C** in the terminal. Before upgrading, stop the app and back up `%LOCALAPPDATA%\Vigil`.

## Dashboard preview

| Dark theme | Light theme |
| --- | --- |
| [![Dark security overview](docs/images/vigil-dark.png)](docs/images/vigil-dark.png) | [![Light security overview](docs/images/vigil-light.png)](docs/images/vigil-light.png) |

The screenshots show the updated Windows console on `main`. [Download the latest source](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/heads/main.zip) and follow [Run from source](#run-from-source) to try it. The v2.0.0 installer and portable ZIP still use the original interface.

Press **Ctrl+K** to jump to a page. In **Event activity**, select a bar to inspect that interval or choose **Inspect peak** to see the events behind the busiest interval.

## What you can do

- **Monitor** processes, network connections, file changes, registry activity and Windows events.
- **Investigate** alerts using process trees, incident timelines, threat intelligence and exportable reports.
- **Review unusual activity** in **Behavior analytics** after about five minutes of learning. Behavioral flags never trigger automatic actions.
- **Respond** with approved actions such as file quarantine or outbound IP blocking. New installations start in **Monitor** mode.

## How to read endpoint risk

On **Overview**, click **Endpoint risk** to see what contributed to the score over the past 24 hours. If one rule fires three times, **Alert severity** shows three alerts, but the score counts that rule once. Vigil groups Microsoft Defender detections into one critical signal.

A score of **0/100** only reflects what Vigil observed. Check **Sensor health** for missing permissions or gaps in collection, especially after first launch.

## Run from source

[Download the latest source ZIP](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/archive/refs/heads/main.zip) and extract it. On Windows, install [Python 3.11 or later](https://www.python.org/downloads/windows/), open PowerShell in the folder containing `run_windows.py` and run the following command.

```powershell
py -3 run_windows.py
```

The first run downloads dependencies into a private environment. Follow the sign-in steps above. To explore sample data offline, open `dashboard.html` from the source folder.

## Documentation

- [Windows architecture](docs/windows-architecture.md) · [Background service](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#optional-background-service) · [Troubleshooting](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#troubleshooting)
- [Detection rules](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#windows-detections-and-correlation) · [Investigations and response](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#windows-investigations-and-response) · [Windows API](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#windows-api)
- [Kafka backend setup](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#full-backend) · [Linux sensor setup](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#live-linux-monitoring)

## Development progress

[Vigil 2.0.0](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/releases/tag/v2.0.0) includes all five milestones. The Windows test run passed 71 automated checks. Machine-wide installation, service startup at boot and some elevated response actions still need validation. [See test coverage and limitations](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/blob/v2.0.0/README.md#validation-and-limits).

Licensed under the [GNU GPL v3.0](LICENSE).
