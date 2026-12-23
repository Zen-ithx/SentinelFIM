"""SentinelFIM command line entry point."""
import argparse
import json
import sqlite3
from pathlib import Path

from fim.baseline import load_baseline, save_baseline
from fim.detector import Detector
from fim.scanner import scan_directory
from fim.telemetry import EventLog


def main():
    parser = argparse.ArgumentParser(description="SentinelFIM endpoint integrity monitoring")
    parser.add_argument("--state", type=Path, default=Path(".sentinel"),
                        help="State directory outside the monitored tree")
    parser.add_argument("--key", type=Path, help="Optional separate HMAC key location")
    parser.add_argument("--rules", type=Path, help="Optional severity policy JSON")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create an authenticated baseline")
    init.add_argument("directory", nargs="?", type=Path, default=Path("test_files"))
    init.add_argument("--exclude", action="append", default=[], help="Glob to exclude")
    scan = commands.add_parser("scan", help="Compare against the trusted baseline")
    scan.add_argument("--json", action="store_true", help="Output machine-readable results")
    monitor = commands.add_parser("monitor", help="Monitor live changes")
    monitor.add_argument("--debounce", type=float, default=0.25)
    monitor.add_argument("--interval", type=float, default=30.0)
    commands.add_parser("verify", help="Authenticate baseline without scanning")
    bench = commands.add_parser("benchmark", help="Measure full versus incremental hashing")
    bench.add_argument("--files", type=int, default=1000)
    bench.add_argument("--changes", type=int, default=10)
    bench.add_argument("--bytes", type=int, default=4096)
    dash = commands.add_parser("dashboard", help="Serve a local read-only dashboard")
    dash.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    state = args.state.resolve()
    db = state / "baseline.sqlite3"
    key = (args.key or state / "baseline.key").resolve()

    def check_locations(root):
        for location in (state, key):
            if location.is_relative_to(root):
                raise ValueError("Baseline, key and log storage must be outside the monitored directory.")

    try:
        if args.command == "benchmark":
            from fim.benchmark import benchmark
            benchmark(args.files, args.changes, args.bytes)
            return 0
        if args.command == "dashboard":
            from fim.dashboard import dashboard
            dashboard(state, args.port)
            return 0
        if args.command == "init":
            root = args.directory.resolve()
            check_locations(root)
            if db.exists():
                raise FileExistsError("Baseline exists. Use a new --state directory to explicitly create a replacement.")
            snapshot = scan_directory(root, tuple(args.exclude))
            if snapshot.errors:
                raise OSError("Baseline creation refused: " + "; ".join(snapshot.errors[:5]))
            baseline = save_baseline(snapshot.files, root, tuple(args.exclude), db, key)
            print(f"Authenticated baseline: {len(baseline.files)} files; {snapshot.skipped} skipped.")
            print(f"Root: {root}\nDatabase: {db}")
            return 0

        baseline = load_baseline(db, key)
        check_locations(baseline.root)
        if args.command == "verify":
            print(f"Baseline authentication OK: {len(baseline.files)} files.")
            return 0

        if args.command == "scan":
            snapshot = scan_directory(baseline.root, baseline.exclusions)
            log = EventLog(state, args.rules, quiet=args.json)
            if snapshot.errors:
                for message in snapshot.errors:
                    log.emit("ERROR", message=message, source="scan")
                print(json.dumps({"complete": False, "errors": snapshot.errors}) if args.json else
                      "Scan incomplete; refusing to classify missing files.")
                return 2
            records = []
            def emit(*a, **kw):
                records.append(log.emit(*a, **kw))
            count = Detector(baseline.files, emit).reconcile(snapshot.files, "scan")
            if args.json:
                print(json.dumps({"complete": True, "changes": records}))
            elif not count:
                print("No integrity violations detected.")
            return int(count > 0)
        if args.command == "monitor":
            from fim.monitor import monitor_directory
            if not (0.05 <= args.debounce <= 10 and 1 <= args.interval <= 86400):
                raise ValueError("Use debounce 0.05-10 seconds and interval 1-86400 seconds.")
            monitor_directory(baseline, EventLog(state, args.rules), args.debounce, args.interval)
            return 0
    except (OSError, ValueError, sqlite3.Error, RuntimeError, KeyError, TypeError) as exc:
        import sys
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
