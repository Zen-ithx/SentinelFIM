"""Recursive filesystem snapshots with explicit failure handling."""
import fnmatch
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .hashing import Fingerprint, fingerprint, is_link


@dataclass
class Snapshot:
    files: dict[str, Fingerprint] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped: int = 0


def excluded(relative: str, patterns: tuple[str, ...]) -> bool:
    parts = relative.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(fnmatch.fnmatchcase(name, pattern)
               for pattern in patterns for name in parts + prefixes)


def relative_path(root: Path, file_path: str | Path) -> str | None:
    if not file_path:
        return None
    try:
        rel = Path(file_path).relative_to(root)
    except ValueError:
        return None
    if not rel.parts or ".." in rel.parts:
        return None
    return rel.as_posix()


def inspect_file(root: Path, relative: str, patterns: tuple[str, ...]) -> Fingerprint | None:
    if excluded(relative, patterns):
        return None
    path = root / relative
    for parent in path.parents:
        if parent == root:
            break
        if is_link(parent):
            return None
    try:
        entry = path.lstat()
    except FileNotFoundError:
        return None
    if is_link(path) or not stat.S_ISREG(entry.st_mode):
        return None
    # A disappearance during hashing is a race, not proof of any permanent deletion :p
    try:
        return fingerprint(path)
    except FileNotFoundError as exc:
        raise OSError(f"File disappeared during hashing: {path}") from exc


def scan_directory(directory: Path, patterns: tuple[str, ...] = ()) -> Snapshot:
    root = directory.resolve()
    result = Snapshot()
    if not root.is_dir():
        result.errors.append(f"Directory does not exist or cannot be accessed: {root}")
        return result

    def onerror(exc):
        result.errors.append(str(exc))

    for folder, subdirs, files in os.walk(root, followlinks=False, onerror=onerror):
        base = Path(folder)
        for name in subdirs[:]:
            path = base / name
            rel = path.relative_to(root).as_posix()
            if excluded(rel, patterns) or is_link(path):
                subdirs.remove(name)
                result.skipped += 1
        for name in files:
            path = base / name
            rel = path.relative_to(root).as_posix()
            try:
                item = inspect_file(root, rel, patterns)
                if item is None:
                    result.skipped += 1
                else:
                    result.files[rel] = item
            except OSError as exc:
                result.errors.append(f"{rel}: {exc}")
    return result
