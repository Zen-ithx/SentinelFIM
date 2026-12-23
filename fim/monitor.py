"""Event-driven monitoring, debouncing, explicit moves, reconciliation."""
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .detector import Detector
from .scanner import excluded, inspect_file, relative_path, scan_directory
from .telemetry import utc_now


class SentinelHandler(FileSystemEventHandler):
    def __init__(self, events, overflow):
        self.events = events
        self.overflow = overflow

    def on_any_event(self, event):
        if event.event_type in {"created", "modified", "deleted", "moved"}:
            try:
                self.events.put_nowait((utc_now(), event))
            except Full:
                self.overflow.set()


def monitor_directory(baseline, log, debounce=0.25, interval=30.0, stop_event=None):
    stop_event = stop_event if stop_event is not None else Event()
    root = baseline.root
    patterns = baseline.exclusions
    events = Queue(maxsize=10000)
    overflow = Event()
    pending = {}
    detector = Detector(baseline.files, log.emit)

    def reconcile(source):
        snapshot = scan_directory(root, patterns)
        if snapshot.errors:
            for error in snapshot.errors:
                log.emit("ERROR", source=source, message=error)
            return False  # No false deletion alerts based on incomplete scans.
        detector.reconcile(snapshot.files, source)
        return True

    def check(relative):
        try:
            detector.update(relative, inspect_file(root, relative, patterns))
            pending.pop(relative, None)
        except OSError as error:
            log.emit("ERROR", path=relative, message=str(error), source="filesystem")
            pending.pop(relative, None)  # Periodic reconciliation will retry.

    def path_of(value):
        relative = relative_path(root, value)
        if relative is None or excluded(relative, patterns):
            return None
        return relative

    def process(captured_at, event):
        src = path_of(event.src_path)
        dest = path_of(getattr(event, "dest_path", None))
        # Preserve the operating system notifications, even if coalesced later.
        log.raw(captured_at=captured_at, event=event.event_type, path=relative_path(root, event.src_path),
                destination=relative_path(root, getattr(event, "dest_path", None)),
                is_directory=event.is_directory, excluded=not (src or dest))

        if not (src or dest):
            return
        if event.is_directory:
            if event.event_type != "modified":
                if event.event_type == "moved" and src and dest:
                    log.emit("DIRECTORY_RENAMED", path=src, destination=dest)
                reconcile("directory_event")
            return

        if event.event_type == "moved" and src and dest and src != dest:
            pending.pop(src, None)
            pending.pop(dest, None)
            try:
                # Windows resolves case-only renames to the same file.
                same_windows_path = (root / src) == (root / dest)
                old_now = None if same_windows_path else inspect_file(root, src, patterns)
                new_now = inspect_file(root, dest, patterns)
                detector.rename(src, dest, old_now, new_now)
            except OSError as error:
                log.emit("ERROR", path=src, destination=dest, message=str(error))
                pending[src] = pending[dest] = time.monotonic() + debounce
            return

        deadline = time.monotonic() + debounce
        for relative in (src, dest):
            if relative:
                pending[relative] = deadline

    if not root.is_dir():
        raise FileNotFoundError(f"Monitoring directory does not exist: {root}")
    observer = Observer()
    observer.schedule(SentinelHandler(events, overflow), str(root), recursive=True)
    observer.start()
    log.emit("MONITOR_STARTED", message=f"Monitoring {root}")
    print("Press Ctrl+C to stop.", flush=True)
    try:
        reconcile("startup")
        next_scan = time.monotonic() + interval
        while not stop_event.is_set():
            try:
                process(*events.get(timeout=min(0.1, debounce)))
            except Empty:
                pass

            now = time.monotonic()
            for relative, deadline in list(pending.items()):
                if deadline <= now:
                    check(relative)

            if overflow.is_set():
                overflow.clear()
                log.emit("ERROR", message="Event queue overflow; some raw events were lost. Reconciling.")
                reconcile("queue_overflow")
                next_scan = time.monotonic() + interval
            elif now >= next_scan:
                reconcile("periodic")
                next_scan = time.monotonic() + interval

            if not observer.is_alive():
                raise RuntimeError("Watchdog observer stopped unexpectedly.")
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()
        log.emit("MONITOR_STOPPED")
