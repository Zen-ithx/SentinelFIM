"""Reproducible local scanning versus incremental hash workload benchmark."""
import json
import tempfile
import time
from pathlib import Path
from .hashing import fingerprint
from .scanner import scan_directory


def benchmark(files=1000, changes=10, size=4096):
    if not 1 <= changes <= files <= 100000 or not 1 <= size <= 1048576:
        raise ValueError("Choose 1 <= changes <= files <= 100000 and 1 <= bytes <= 1048576.")
    if files * size > 512 * 1024 * 1024:
        raise ValueError("Benchmark dataset is limited to 512 MiB.")
    with tempfile.TemporaryDirectory(prefix="sentinelfim-bench-") as folder:
        root = Path(folder)
        paths = [root / f"file-{i:06}.bin" for i in range(files)]
        for path in paths:
            path.write_bytes(b"a" * size)
        first = scan_directory(root)
        if first.errors or len(first.files) != files:
            raise RuntimeError("Benchmark baseline scan failed.")
        for path in paths[:changes]:
            path.write_bytes(b"b" * size)
        start = time.perf_counter()
        full = scan_directory(root)
        full_ms = (time.perf_counter() - start) * 1000
        if full.errors:
            raise RuntimeError("Benchmark full scan failed.")
        start = time.perf_counter()
        incremental = {p.name: fingerprint(p) for p in paths[:changes]}
        incremental_ms = (time.perf_counter() - start) * 1000
        assert all(full.files[k] == v for k, v in incremental.items())
        print(json.dumps({
            "files": files, "changed_files": changes, "bytes_per_file": size,
            "full_scan_ms": round(full_ms, 3),
            "incremental_hashing_ms": round(incremental_ms, 3),
            "full_scan_files_hashed": files, "incremental_files_hashed": changes,
            "hash_work_reduction_pct": round((1 - changes / files) * 100, 2),
            "scope": "Snapshot vs known-path hash work; not live detection latency."
        }, indent=2))
