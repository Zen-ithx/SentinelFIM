"""Structured JSON Lines telemetry and configurable severity rules."""
import fnmatch
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class EventLog:
    def __init__(self, state: Path, rules_path: Path | None = None, quiet=False):
        state.mkdir(parents=True, exist_ok=True)
        self.state = state
        self.session = uuid.uuid4().hex
        self.quiet = quiet
        self.rules = []
        if rules_path:
            self.rules = json.loads(rules_path.read_text(encoding="utf-8"))["rules"]
            for rule in self.rules:
                if rule["severity"] not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    raise ValueError("Invalid severity rule.")

    def _write(self, filename, data):
        record = {"timestamp": utc_now(), "session": self.session, **data}
        with (self.state / filename).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")
        return record

    def raw(self, **data):
        return self._write("raw-events.jsonl", data)

    def emit(self, event, **data):
        statuses = {data.get("integrity"), data.get("destination_integrity")}
        severity = ("HIGH" if "MISSING_FILE" in statuses else
                    "MEDIUM" if statuses & {"HASH_MISMATCH", "METADATA_CHANGE"} else
                    "LOW" if "NEW_FILE" in statuses else
                    "HIGH" if event == "ERROR" else "INFO")
        rank = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for rule in self.rules:
            if any(fnmatch.fnmatchcase(data.get(field) or "", rule["pattern"])
                   for field in ("path", "destination")):
                severity = max(severity, rule["severity"], key=rank.index)
        record = self._write("events.jsonl", {"event": event, "severity": severity, **data})
        if not self.quiet:
            target = str(data.get("path", ""))
            if data.get("destination"):
                target += " -> " + data["destination"]
            details = " | ".join(str(data[k]) for k in (
                "integrity", "destination_integrity", "message") if data.get(k))
            print(f"[{record['severity']}] [{event}] {target}" +
                  (f" | {details}" if details else ""), flush=True)
        return record
