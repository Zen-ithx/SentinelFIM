"""Independent observed-state transitions and baseline integrity status."""
from dataclasses import asdict
from .hashing import Fingerprint


def integrity(trusted: Fingerprint | None, current: Fingerprint | None) -> str:
    if trusted == current:
        return "MATCHES_BASELINE"
    if trusted is None:
        return "NEW_FILE"
    if current is None:
        return "MISSING_FILE"
    if trusted.sha256 != current.sha256:
        return "HASH_MISMATCH"
    return "METADATA_CHANGE"


def transition(before, after):
    if before == after:
        return None
    if before is None:
        return "ADDED"
    if after is None:
        return "DELETED"
    if before.sha256 == after.sha256:
        return "METADATA_CHANGED"
    return "MODIFIED"


def encode(value):
    return asdict(value) if value is not None else None


class Detector:
    def __init__(self, baseline, emit):
        self.baseline = baseline
        self.observed = dict(baseline)
        self.emit = emit

    def update(self, path, current, source="filesystem"):
        before = self.observed.get(path)
        event = transition(before, current)
        self._set(path, current)
        if event:
            self.emit(event, path=path, source=source,
                      integrity=integrity(self.baseline.get(path), current),
                      before=encode(before), after=encode(current))
        return event

    def _set(self, path, value):
        if value is None:
            self.observed.pop(path, None)
        else:
            self.observed[path] = value

    def reconcile(self, files, source="reconciliation"):
        count = 0
        for path in sorted(self.observed.keys() | files.keys()):
            if self.update(path, files.get(path), source):
                count += 1
        return count

    def rename(self, old, new, old_now, new_now):
        before = self.observed.get(old)
        destination_before = self.observed.get(new)
        self._set(old, old_now)
        self._set(new, new_now)
        self.emit("RENAMED", path=old, destination=new, source="filesystem",
                  integrity=integrity(self.baseline.get(old), old_now),
                  destination_integrity=integrity(self.baseline.get(new), new_now),
                  before=encode(before), after=encode(new_now),
                  destination_before=encode(destination_before),
                  source_after=encode(old_now))
