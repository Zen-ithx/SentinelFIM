import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing

from fim.baseline import save_baseline, load_baseline
from fim.detector import Detector, integrity
from fim.hashing import fingerprint
from fim.scanner import scan_directory
from fim.telemetry import EventLog
from fim.dashboard import recent_events


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "files"
        self.root.mkdir()
        self.state = self.base / "state"
        self.db = self.state / "baseline.sqlite3"
        self.key = self.state / "baseline.key"
        self.file = self.root / "original.txt"
        self.file.write_bytes(b"original")

    def tearDown(self):
        self.temp.cleanup()

    def create(self):
        result = scan_directory(self.root)
        self.assertEqual(result.errors, [])
        return save_baseline(result.files, self.root, (), self.db, self.key)

    def test_streaming_hash(self):
        data = b"test" * 100000
        self.file.write_bytes(data)
        self.assertEqual(fingerprint(self.file).sha256, hashlib.sha256(data).hexdigest())

    def test_recursive_exclusion(self):
        folder = self.root / "nested"
        folder.mkdir()
        (folder / "keep.txt").write_text("abc")
        (folder / "skip.tmp").write_text("abc")
        s = scan_directory(self.root, ("*.tmp",))
        self.assertEqual(set(s.files), {"original.txt", "nested/keep.txt"})
        self.assertEqual(s.errors, [])

    def test_missing_root_is_error(self):
        self.assertTrue(scan_directory(self.root / "missing").errors)

    def test_baseline_round_trip(self):
        original = self.create()
        loaded = load_baseline(self.db, self.key)
        self.assertEqual(original, loaded)

    def test_no_overwrite(self):
        self.create()
        with self.assertRaises(FileExistsError):
            self.create()

    def test_baseline_tampering(self):
        self.create()
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE files SET sha256 = ?", ("0" * 64,))
        with self.assertRaisesRegex(ValueError, "authentication FAILED"):
            load_baseline(self.db, self.key)

    def test_missing_key_rejected(self):
        self.create()
        self.key.unlink()
        with self.assertRaises(FileNotFoundError):
            load_baseline(self.db, self.key)

    def test_new_file_modified_and_deleted(self):
        b = self.create()
        records = []
        d = Detector(b.files, lambda event, **data: records.append((event, data)))
        new = self.root / "new.txt"
        new.write_text("one")
        d.update("new.txt", fingerprint(new))
        d.update("new.txt", fingerprint(new))
        new.write_text("two")
        d.update("new.txt", fingerprint(new))
        new.unlink()
        d.update("new.txt", None)
        self.assertEqual([e for e, _ in records], ["ADDED", "MODIFIED", "DELETED"])
        self.assertEqual(records[1][1]["integrity"], "NEW_FILE")
        self.assertEqual(records[-1][1]["integrity"], "MATCHES_BASELINE")

    def test_rename_preserves_both_paths(self):
        b = self.create()
        records = []
        d = Detector(b.files, lambda event, **data: records.append((event, data)))
        new = self.root / "renamed.txt"
        self.file.rename(new)
        d.rename("original.txt", "renamed.txt", None, fingerprint(new))
        self.assertEqual(len(records), 1)
        event, data = records[0]
        self.assertEqual(event, "RENAMED")
        self.assertEqual(data["integrity"], "MISSING_FILE")
        self.assertEqual(data["destination_integrity"], "NEW_FILE")
        self.assertEqual(d.reconcile(scan_directory(self.root).files), 0)

    def test_reconciliation_detects_missed_events(self):
        b = self.create()
        records = []
        d = Detector(b.files, lambda event, **data: records.append(event))
        self.file.write_text("changed")
        self.assertEqual(d.reconcile(scan_directory(self.root).files), 1)
        self.assertEqual(d.reconcile(scan_directory(self.root).files), 0)
        self.assertEqual(records, ["MODIFIED"])

    def test_restoration(self):
        b = self.create()
        self.file.write_text("changed")
        self.assertEqual(integrity(b.files["original.txt"], fingerprint(self.file)), "HASH_MISMATCH")
        self.file.write_bytes(b"original")
        self.assertEqual(integrity(b.files["original.txt"], fingerprint(self.file)), "MATCHES_BASELINE")

    def test_json_telemetry_and_severity(self):
        rules = self.base / "rules.json"
        rules.write_text(json.dumps({"rules": [{"pattern": "*.txt", "severity": "CRITICAL"}]}))
        log = EventLog(self.state, rules, quiet=True)
        log.raw(event="created", path="x.txt")
        log.emit("ADDED", path="x.txt", integrity="NEW_FILE")
        recent = recent_events(self.state / "events.jsonl")
        self.assertEqual(recent[0]["severity"], "CRITICAL")
        self.assertEqual(recent[0]["event"], "ADDED")
        self.assertTrue((self.state / "raw-events.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
