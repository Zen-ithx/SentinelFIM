"""Authenticated SQLite baseline snapshots (HMAC-SHA256)."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .hashing import Fingerprint


@dataclass
class Baseline:
    root: Path
    exclusions: tuple[str, ...]
    created_at: str
    files: dict[str, Fingerprint]


def canonical(baseline: Baseline) -> bytes:
    return json.dumps({
        "schema": 2,
        "root": str(baseline.root),
        "exclusions": baseline.exclusions,
        "created_at": baseline.created_at,
        "files": {name: asdict(value) for name, value in baseline.files.items()}
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def signature(baseline: Baseline, key: bytes) -> str:
    return hmac.new(key, canonical(baseline), hashlib.sha256).hexdigest()


def read_key(key_path: Path) -> bytes:
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ValueError("Invalid baseline authentication key.")
    return key


def save_baseline(files, root, exclusions, db_path, key_path):
    if db_path.exists():
        raise FileExistsError("A baseline already exists. Use a separate --state directory for a fresh baseline.")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if not key_path.exists():
        fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(secrets.token_bytes(32))
    key = read_key(key_path)
    baseline = Baseline(root.resolve(), tuple(exclusions),
                        datetime.now(timezone.utc).isoformat(), files)
    fd, name = tempfile.mkstemp(prefix=".baseline-", suffix=".db", dir=db_path.parent)
    os.close(fd)
    tmp = Path(name)
    try:
        with closing(sqlite3.connect(tmp)) as conn, conn:
            conn.execute("CREATE TABLE metadata (schema_version INTEGER, root TEXT, exclusions TEXT, created_at TEXT, mac TEXT)")
            conn.execute("CREATE TABLE files (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, mode INTEGER NOT NULL)")
            conn.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?)",
                         (2, str(baseline.root), json.dumps(exclusions),
                          baseline.created_at, signature(baseline, key)))
            conn.executemany("INSERT INTO files VALUES (?, ?, ?, ?)",
                             [(p, f.sha256, f.size, f.mode) for p, f in files.items()])
        # Publish only a complete database, without overwriting another baseline.
        os.link(tmp, db_path)
    finally:
        tmp.unlink(missing_ok=True)
    return baseline


def load_baseline(db_path: Path, key_path: Path) -> Baseline:
    key = read_key(key_path)
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        metadata = conn.execute("SELECT * FROM metadata").fetchall()
        if len(metadata) != 1:
            raise ValueError("Invalid baseline metadata.")
        schema, root, exclusions, created, mac = metadata[0]
        if schema != 2:
            raise ValueError("Unsupported baseline schema.")
        rows = conn.execute("SELECT path, sha256, size, mode FROM files").fetchall()
    baseline = Baseline(Path(root), tuple(json.loads(exclusions)), created,
                        {p: Fingerprint(d, s, m) for p, d, s, m in rows})
    if not hmac.compare_digest(signature(baseline, key), mac):
        raise ValueError("Baseline authentication FAILED. Do not trust this database.")
    return baseline
