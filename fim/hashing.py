"""Stable, streaming SHA-256 fingerprints."""

import hashlib
import os
import stat
import time

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Fingerprint:
    sha256: str
    size: int
    mode: int


def is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def fingerprint(path: Path, attempts: int = 3) -> Fingerprint:

    def signature(s):
        return (
            s.st_dev,
            s.st_ino,
            s.st_size,
            s.st_mtime_ns,
            s.st_ctime_ns,
            stat.S_IMODE(s.st_mode)
        )

    for attempt in range(attempts):

        initial = path.lstat()

        if is_link(path) or not stat.S_ISREG(initial.st_mode):
            raise OSError(f"Not a regular file: {path}")

        digest = hashlib.sha256()
        bytes_read = 0

        with path.open("rb") as handle:
            before = os.fstat(handle.fileno())

            while chunk := handle.read(65536):
                digest.update(chunk)
                bytes_read += len(chunk)

            after = os.fstat(handle.fileno())

        final = path.lstat()

        path_stable = signature(initial) == signature(final)
        handle_stable = signature(before) == signature(after)

        size_stable = (
            initial.st_size
            == before.st_size
            == after.st_size
            == final.st_size
            == bytes_read
        )

        # Windows path and handle metadata can differ.
        # Compare each source against itself instead.
        identity_stable = (
            os.name == "nt"
            or signature(initial) == signature(before)
        )

        if (
            path_stable
            and handle_stable
            and size_stable
            and identity_stable
        ):
            return Fingerprint(
                digest.hexdigest(),
                final.st_size,
                stat.S_IMODE(final.st_mode)
            )

        time.sleep(0.05 * (attempt + 1))

    raise OSError(f"File changed while being hashed: {path}")


def calculate_hash(file_path: Path) -> str:
    return fingerprint(file_path).sha256