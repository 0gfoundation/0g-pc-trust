"""deployments.json as it is published now, read only to explain a refusal: a registry that
has been replaced since this version was built no longer gets new records, and "not in the
registry" alone does not say so. It decides nothing. Whoever can write that file could
otherwise name a contract that approves anything, so the deployments a certificate is judged
by are the pinned ones (registry.py), and only a new version of this package adds one."""

import json
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future

from .._util import UNCOMPRESSED, read_body, run_apart

# A fixed address: versions already installed read it (contracts/README.md, "Replacing the contract").
PUBLISHED_DEPLOYMENTS = "https://raw.githubusercontent.com/0gfoundation/0g-pc-trust/main/contracts/deployments.json"
MAX_BYTES = 1 << 20


def fetch_published(client):
    """The list, over an httpx (or httpx2) Client."""
    with client.stream("GET", PUBLISHED_DEPLOYMENTS, headers=UNCOMPRESSED) as res:
        if res.status_code != 200:
            raise RuntimeError(f"HTTP {res.status_code}")
        return json.loads(read_body(res, MAX_BYTES))


class PublishedDeployments:
    """The published list, kept for `keep` seconds; after a read that failed, not read
    again for `retry`. fetch() reads it, in a thread of its own: a caller waits at most
    until `timeout` after the read began. Thread-safe."""

    def __init__(self, fetch: Callable[[], object], *, timeout: float = 3, keep: float = 600, retry: float = 60, now=time.monotonic):
        self.fetch, self.timeout, self.keep, self.retry, self.now = fetch, timeout, keep, retry, now
        self._lock = threading.Lock()
        self._read: Future | None = None
        self._at = 0.0  # when that read began

    def get(self):
        """The list, or None when it cannot be read in time. Never raises. Concurrent
        calls share one read."""
        with self._lock:
            if self._read is None or self._stale(self._read):
                self._at = self.now()
                self._read = run_apart(self.fetch, "0g-gateway-verify deployments.json")
            read, left = self._read, self._at + self.timeout - self.now()
        try:
            return read.result(max(left, 0))
        except Exception:
            return None

    def _stale(self, read: Future) -> bool:
        if not read.done():
            return False
        return self.now() - self._at >= (self.keep if read.exception() is None else self.retry)
