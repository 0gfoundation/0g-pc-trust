"""app-compose.json, the document dstack's compose hash is the SHA-256 of, and the §8
stand-in's comparison of its docker_compose_file with a published release."""

import hashlib
import json
from dataclasses import dataclass


@dataclass
class AppCompose:
    app_compose: dict | None = None
    no_docker_compose: bool = False
    error: str | None = None


def verify_app_compose(raw: bytes, compose_hash: bytes) -> AppCompose:
    """An app-compose.json checked against the compose hash the quote binds."""
    got = hashlib.sha256(raw).digest()
    if got != bytes(compose_hash):
        return AppCompose(error=f"app-compose digest {got.hex()} does not match the compose_hash {bytes(compose_hash).hex()}")
    try:
        ac = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        return AppCompose(error=f"app-compose is not valid JSON: {e}")
    if not isinstance(ac, dict):
        return AppCompose(error="app-compose is not a JSON object")
    dc = ac.get("docker_compose_file")
    if not isinstance(dc, str) or dc.strip() == "":
        return AppCompose(no_docker_compose=True)
    return AppCompose(app_compose=ac)


def _lines(s: str) -> list[str]:
    out = s.replace("\r\n", "\n").split("\n")
    if out and out[-1] == "":
        out.pop()
    return out


@dataclass(frozen=True)
class Release:
    label: str
    content: bytes | str


def match_compose(docker_compose_file: str, releases: list[Release]) -> str | None:
    """The stand-in V6: the label of the release whose docker-compose.release.yml equals
    the deployed docker_compose_file line for line, or None."""
    g = _lines(docker_compose_file)
    for r in releases:
        c = r.content.decode("utf-8", "replace") if isinstance(r.content, (bytes, bytearray)) else str(r.content)
        if _lines(c) == g:
            return r.label
    return None
