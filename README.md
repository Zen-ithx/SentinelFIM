# SentinelFIM

Event-driven endpoint file integrity monitoring and security telemetry for Windows and Linux.

SentinelFIM maintains an authenticated inventory of a monitored directory, verifies SHA-256 file fingerprints, correlates native filesystem move notifications, and emits structured security events suitable for downstream SIEM ingestion.

## Quick start

Requires Python 3.12+ (3.13 recommended) and a filesystem supporting hard links for publishing complete baseline databases, such as NTFS or ext4.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python main.py init demo_files
python main.py verify
python main.py scan
python main.py monitor
```

Choose a known-clean directory when initializing a baseline. A baseline is explicitly trusted, not scanned for malware. The new state lives in `.sentinel/`, not in the older prototype's `baseline.db`.

Open a second terminal to launch the dashboard:

```sh
python main.py dashboard
```

Visit http://127.0.0.1:8765. The dashboard reads the latest 250 events, automatically refreshes, and supports filtering and search. It is read-only and binds to loopback, not your network.

## Commands

| Command | Function |
| --- | --- |
| `init [directory] [--exclude GLOB]` | Explicitly create a trusted snapshot; never overwrite an existing baseline |
| `verify` | Authenticate the baseline with HMAC-SHA256, without hashing monitored files |
| `scan [--json]` | Perform an integrity comparison; exit 0 if clean, 1 if changes, 2 on errors |
| `monitor [--debounce SECONDS] [--interval SECONDS]` | Watch live events and periodically reconcile |
| `dashboard [--port PORT]` | View recent security events locally |
| `benchmark --files 1000 --changes 10 --bytes 4096` | Measure full vs known-changed-path hashing |

State and key paths are global flags and go before the command. For a new independent baseline or a deliberately approved replacement:

```sh
python main.py --state .sentinel-new init demo_files --exclude "*.tmp"
python main.py --state .sentinel-new monitor
```

The older baseline is not modified or automatically trusted. For more meaningful key separation, use the same external key file for every operation with `--key PATH`. Keep the key outside the monitored directory, restrict access and back it up securely.

Policy example:

```sh
python main.py --rules rules.example.json monitor
```

Rules use case-sensitive glob patterns and increase the default severity; exclusions can match filenames, relative paths, and directory components.

## Example output

```text
[LOW] [ADDED] notes.txt | NEW_FILE
[LOW] [MODIFIED] notes.txt | NEW_FILE
[HIGH] [RENAMED] original.txt -> backup.txt | MISSING_FILE | NEW_FILE
```

The filesystem event describes the last observed transition. Integrity status describes deviation from the immutable baseline. They are not interchangeable. A file modified after being added is a MODIFIED event with NEW_FILE integrity. During periodic scans, a delete and add without native move evidence are not assumed to be a rename.

## Architecture

```mermaid
flowchart LR
    A[Filesystem] --> B[Watchdog]
    B --> C[Bounded event queue]
    C --> D[Raw JSONL]
    C --> E[Debounce and rename correlation]
    F[Periodic scanner] --> G[Detector]
    E --> G
    H[(SQLite HMAC baseline)] --> G
    G --> I[Security event JSONL]
    I --> J[Local dashboard / SIEM ingestion]
```

- Streaming SHA-256 plus file size and portable mode bits.
- Pre/post read metadata checks detect many concurrent writes.
- Relative paths, configurable exclusions, explicit scan errors, refusal to generate deletion alerts from incomplete reconciliation.
- Baseline HMAC covers root, exclusions, creation time, and inventory.
- Native move notifications produce one RENAMED event with both paths and their integrity states.
- Debounce suppresses repeated checks after bursty editor writes. Raw notifications remain in a separate log, unless the queue overflows or the process loses them.
- Periodic reconciliation recovers observable state changes missed by native notifications.
- JSONL records include timestamps, session IDs, source, severity, old/new fingerprints, paths, and integrity states.
- Unit tests and GitHub Actions on Windows and Ubuntu.

## Telemetry

`.sentinel/raw-events.jsonl` stores filesystem notifications (including queued capture time and processed timestamp). `.sentinel/events.jsonl` stores interpreted security events. Both are append-only from this application, not cryptographically immutable. The dashboard does not alter or upload the logs. Treat paths and hashes as potentially sensitive.

## Benchmark

```sh
python main.py benchmark --files 1000 --changes 10
```

The benchmark creates a disposable dataset outside the monitored root and compares full scanning with rehashing known changed files. It reports elapsed times and number of files hashed. It does **not** measure end-to-end alert latency or CPU savings. Report results from your own PC, along with dataset size, OS, CPU, storage and methodology.

## Threat model and limitations

- This is an educational endpoint sensor, not a production EDR or antivirus. A changed file is not necessarily malicious.
- HMAC detects baseline alterations if an attacker cannot obtain or replace the key. The default key is separate from the database but stored on the same host; it does not defend against a fully compromised user or administrator. It also does not prevent rollback to an older valid baseline. Use OS ACLs, external key custody, remote log collection and authenticated version tracking for stronger guarantees.
- The application does not write to files it monitors. It skips symlinks and directory junctions, but cannot guarantee race-free containment against a privileged attacker manipulating paths. Snapshots are not atomic.
- Windows mode bits are not equivalent to full NTFS ACLs. Full ACLs, ownership, registry monitoring and process attribution are not implemented.
- Raw notifications are best-effort. Queue overflow is reported and triggers reconciliation; short-lived activity can still be missed. Debouncing may intentionally suppress short-lived *processed* transitions. A rename reported by an OS is trusted as notification evidence, not as proof of actor identity.
- Inaccessible files and unstable snapshots produce errors. A periodically checked file may remain unverified until a successful later scan.
- Logs are local and unbounded; apply rotation, disk quotas, retention policies, and external forwarding before long-running deployment.
- The dashboard is intended for one local user, with no authentication or TLS. Do not expose it to the network.
- Do not monitor entire system drives as a beginner; use an authorized test directory. Do not publish your live baseline, keys or personal logs.

## Development

```sh
python -m unittest discover -s tests -v
```

The CI workflow repeats the unit suite on Linux and Windows. Local functional testing should also include Explorer rename, file deletion, restoration, inaccessible files and directory rename. 


## Native desktop client

The optional PySide6 interface reuses the same baseline, detector, monitor, and JSONL logs as the CLI. The desktop client uses the project's default `.sentinel/` state directory. Use `python desktop.py --state .sentinel-demo` for a separate demo session. It runs the monitor on a worker thread, not the UI thread.

```sh
python -m pip install -r requirements-desktop.txt
python desktop.py
```

Choose a known-clean test directory, create a baseline, verify it, then start monitoring. The current trusted directory is selected automatically if an authenticated baseline already exists. Stop the CLI monitor before starting the desktop monitor: running both against the same state can cause duplicate alerts. The desktop window shows recent events, severity and search filtering, JSON inspection, and start/stop controls. It does not install a persistent OS service or require administrator rights. The local web dashboard and CLI remain available.

## Measured performance

Benchmark run on Windows 11, Ryzen 5 7500F, 32 GB DDR5, Python 3.13. Workload: 10,000 files at 4 KiB each, with 100 known changed files (1%). Three trials:

| Trial | Full scan (ms) | Known-path incremental hashing (ms) |
| --- | ---: | ---: |
| 1 | 1437.519 | 8.425 |
| 2 | 1372.593 | 8.251 |
| 3 | 1356.240 | 8.373 |
| Median | 1372.593 | 8.373 |

The ratio of medians is approximately **163.9x**, a **99.39% elapsed-time reduction** and **99% fewer files hashed** for this workload. The incremental measurement follows the full scan, so filesystem caching may affect timing. This is a known-path hashing microbenchmark, not an end-to-end detection latency measurement or a universal speedup.

The public repo contains synthetic fixtures in `demo_files/`; local personal test data, private baselines, HMAC keys, and event logs are intentionally ignored.
