
# SentinelFIM

<img width="2551" height="1439" alt="image" src="https://github.com/user-attachments/assets/88bf4fd2-72cb-4cc1-8ca1-90034976ca23" />

A cross-platform, event-driven file integrity monitor built with Python. SentinelFIM tracks changes to monitored files, verifies their integrity against authenticated baselines, and records security events through a CLI or native desktop application.

I built this project to explore endpoint security, filesystem monitoring, cryptographic verification, and security event processing. 

On the cybersec grind!!!.

## Features

- Real-time filesystem monitoring with creation, modification, deletion, and rename detection
- SHA-256 file hashing and HMAC-authenticated SQLite baselines
- Event debouncing, deduplication, and periodic reconciliation
- Configurable monitoring directories, exclusions, and alert severity
- Structured JSONL telemetry for security analysis and future SIEM integration
- Native desktop application built with PySide6
- Local web dashboard and scriptable CLI
- Automated testing on Windows and Linux

## Getting started

Requires Python 3.12 or later.

```bash
git clone https://github.com/Zen-ithx/SentinelFIM.git
cd SentinelFIM
python -m venv .venv
```

Activate the virtual environment.

**Windows**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux**

```bash
source .venv/bin/activate
```

### Desktop application

```bash
pip install -r requirements-desktop.txt
python desktop.py
```

Select a directory, create a baseline, and start monitoring. File changes will appear in the event history with their severity and integrity status.

### Command-line interface

```bash
pip install -r requirements.txt
python main.py init demo_files
python main.py monitor
```

| Command | Description |
|---|---|
| `init [directory]` | Create a trusted baseline |
| `verify` | Authenticate the stored baseline |
| `scan` | Perform a one-time integrity check |
| `monitor` | Monitor filesystem activity in real time |
| `dashboard` | Launch the local web dashboard |
| `benchmark` | Benchmark file hashing performance |

The web dashboard is available at `http://127.0.0.1:8765`.

## How it works

SentinelFIM creates a baseline containing the SHA-256 fingerprints and metadata of files in a selected directory. The baseline is stored in SQLite and authenticated using HMAC-SHA256.

Filesystem notifications trigger integrity checks on affected files rather than requiring repeated full-directory scans. Periodic reconciliation helps detect changes missed by the operating system's event notifications.

```mermaid
flowchart LR
    A[Filesystem] --> B[Event Queue]
    B --> C[Event Processing]
    C --> D[Integrity Engine]
    E[(Authenticated Baseline)] --> D
    D --> F[Security Telemetry]
    F --> G[Desktop Application]
    F --> H[Web Dashboard]
```

Example monitoring output:

```text
[LOW]    [ADDED]    notes.txt | NEW_FILE
[LOW]    [MODIFIED] notes.txt | NEW_FILE
[MEDIUM] [MODIFIED] config.json | HASH_MISMATCH
[HIGH]   [RENAMED]  settings.conf -> backup.conf
[HIGH]   [DELETED]  original.txt | MISSING_FILE
```

Filesystem events and baseline integrity status are tracked separately. For example, modifying a newly created file generates a `MODIFIED` event while retaining its `NEW_FILE` integrity status.

## Performance

Benchmarked on a Ryzen 5 7500F with 32 GB RAM, Windows 11, and Python 3.13 using 10,000 files of 4 KiB each, with 100 modified files.

| Trial | Full scan | Incremental hashing |
|---|---:|---:|
| 1 | 1,437.52 ms | 8.43 ms |
| 2 | 1,372.59 ms | 8.25 ms |
| 3 | 1,356.24 ms | 8.37 ms |
| **Median** | **1,372.59 ms** | **8.37 ms** |

- **163.9×** median-based speedup
- **99%** fewer files hashed
- **99.39%** reduction in elapsed time

These results compare full-directory scanning against hashing known changed files, rather than end-to-end detection latency.

To reproduce the benchmark:

```bash
python main.py benchmark --files 10000 --changes 100
```

## Testing

```bash
python -m unittest discover -s tests -v
```

The project includes 12 automated tests covering baseline authentication, tampering, file hashing, event classification, rename detection, reconciliation, and telemetry.

GitHub Actions is configured to run the test suite on both Windows and Ubuntu.

## Security considerations

SentinelFIM is an educational security engineering project. It detects changes to monitored files but does not prevent unauthorized access or modification.

Baseline authentication detects tampering provided the authentication key remains protected. Filesystem notifications are best-effort, and local security logs are not tamper-proof. Periodic reconciliation helps address missed notifications.

Only monitor directories you are authorized to access. Local baselines, authentication keys, private test files, and event logs are excluded from version control.

Honestly, if you see a random repo from a student and want to use it as your security system without any deeper research then what the heck are ya doin.

## Tech stack

Python · SQLite · Watchdog · PySide6 · SHA-256 · HMAC · GitHub Actions

## References and Inspiration

- [Josh Madakor — Hashing Algorithms and Building a File Integrity Monitor](https://www.youtube.com/watch?v=WJODYmk4ys8)
- [Vinsloev Academy — File Integrity Checker in Python](https://www.youtube.com/watch?v=g-zjgBGELH0)
- [Wazuh — File Integrity Monitoring](https://documentation.wazuh.com/current/getting-started/use-cases/file-integrity.html)
- [Wazuh — How File Integrity Monitoring Works](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/how-it-works.html)
- [Ben Wendt — File Integrity Monitoring in Python](https://benwendt.ca/articles/file-integrity-monitoring/)


Next:
Get a bodyguard for the files ,yknow? 

## License

MIT
