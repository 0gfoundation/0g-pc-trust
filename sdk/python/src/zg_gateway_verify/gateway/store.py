"""A read-only file tree for evidence records: an in-memory map (tests, vectors) or a
directory on disk (an archive checkout)."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    name: str
    dir: bool


class MapStore:
    def __init__(self, files: dict[str, bytes]):
        """files: keyed by slash-separated relative path."""
        self.files = files

    def read(self, p: str) -> bytes | None:
        return self.files.get(p)

    def list(self, d: str) -> list[Entry]:
        """Immediate children of d."""
        prefix = "" if d == "" else f"{d}/"
        seen: dict[str, bool] = {}
        for p in self.files:
            if not p.startswith(prefix):
                continue
            rest = p[len(prefix):]
            name, sep, _ = rest.partition("/")
            seen[name] = seen.get(name, False) or bool(sep)
        return [Entry(n, isdir) for n, isdir in sorted(seen.items())]


class DirStore:
    def __init__(self, root: str):
        self.root = root

    def read(self, p: str) -> bytes | None:
        try:
            with open(os.path.join(self.root, p), "rb") as f:
                return f.read()
        except OSError:
            return None

    def list(self, d: str) -> list[Entry]:
        """A link is listed as what it is, not what it points at, as pcverify's os.DirFS
        lists it: a linked directory is not a directory; a linked file reads through."""
        try:
            with os.scandir(os.path.join(self.root, d)) as it:
                return sorted((Entry(e.name, e.is_dir(follow_symlinks=False)) for e in it), key=lambda e: e.name)
        except OSError:
            return []
