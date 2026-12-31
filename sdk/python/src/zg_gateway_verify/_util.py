import threading
from concurrent.futures import Future


def run_apart(fn, name: str) -> Future:
    """fn() in a thread of its own, which does not keep the process from ending."""
    fut: Future = Future()

    def run():
        try:
            fut.set_result(fn())
        except BaseException as e:
            fut.set_exception(e)

    try:
        threading.Thread(target=run, name=name, daemon=True).start()
    except RuntimeError:  # no more threads: here, then
        run()
    return fut


UNCOMPRESSED = {"accept-encoding": "identity"}

# What a verdict is made from has to be current, and a proxy may keep responses: a CRL read
# before a revocation would hide it until that copy expires. no-cache has the proxy ask the
# server. no-store, for one that then still answers from its copy when the server fails
# (stale-if-error, which Let's Encrypt's CRLs allow).
UNCACHED = {"cache-control": "no-cache, no-store", "pragma": "no-cache"}


def read_body(res, limit: int) -> bytes:
    """The body of a response (httpx's or httpx2's, streamed, asked for UNCOMPRESSED), of at
    most limit bytes. A compressed one is refused: httpx hands out a chunk only once all of
    it is unpacked, and a few kB can hold gigabytes."""
    encoding = res.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity"):
        raise RuntimeError(f"compressed ({encoding[:40]}), which was not asked for")
    buf = bytearray()
    for chunk in res.iter_bytes():
        buf += chunk
        if len(buf) > limit:
            raise RuntimeError(f"larger than {limit} bytes")
    return bytes(buf)
