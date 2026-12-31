"""app-compose.json, the document dstack's compose hash is the SHA-256 of, and the §8
stand-in's comparison of its docker_compose_file with a published release.

Its digest is all that authenticates it, so whoever deploys the gateway writes it, and it
is read here as pcverify reads it (0g-pc-e2ee client/evidence VerifyAppCompose): with
encoding/json into a struct of three fields, then strings.TrimSpace on the compose file.
tests/test_appcompose_parity.py holds the cases that tell readings apart."""

import hashlib
from dataclasses import dataclass

from ..attest import _go


@dataclass
class AppCompose:
    """The members pcverify reads; error says why it would not decode, and
    no_docker_compose that it decoded with no compose file to compare."""

    name: str = ""
    docker_compose_file: str = ""
    allowed_envs: list[str] | None = None
    no_docker_compose: bool = False
    error: str | None = None


def _decode(raw: bytes) -> AppCompose:
    """json.Unmarshal(raw, &AppCompose{}): names match case-insensitively, a repeated one
    is read again over the last, null leaves a field as it was, and the other members
    are not read beyond being JSON."""
    v = _go.loads(raw)
    ac = AppCompose()
    if v is None:
        return ac
    if not isinstance(v, _go.Obj):
        raise _go.Bad("app-compose is not an object")
    envs = None
    for f, x in _go.members(v, "name", "docker_compose_file", "allowed_envs"):
        if f == "name":
            ac.name = _go.string(x, ac.name, "name")
        elif f == "docker_compose_file":
            ac.docker_compose_file = _go.string(x, ac.docker_compose_file, "docker_compose_file")
        else:
            envs = _go.slice_of(x, envs, lambda e, old: _go.string(e, old, "allowed_envs[]"), str, "allowed_envs")
    ac.allowed_envs = None if envs is None else list(envs)
    return ac


def verify_app_compose(raw: bytes, compose_hash: bytes) -> AppCompose:
    """An app-compose.json checked against the compose hash the quote binds."""
    got = hashlib.sha256(raw).digest()
    if got != bytes(compose_hash):
        return AppCompose(error=f"app-compose digest {got.hex()} does not match the compose_hash {bytes(compose_hash).hex()}")
    try:
        ac = _decode(raw)
    except _go.Bad as e:
        return AppCompose(error=f"app-compose is not valid JSON: {e}")
    if _go.trim_space(ac.docker_compose_file) == "":
        ac.no_docker_compose = True
    return ac


def _lines(b: bytes) -> list[bytes]:
    out = b.replace(b"\r\n", b"\n").split(b"\n")
    if out and out[-1] == b"":
        out.pop()
    return out


@dataclass(frozen=True)
class Release:
    label: str
    content: bytes | str


def match_compose(docker_compose_file: str, releases: list[Release]) -> str | None:
    """The stand-in V6: the label of the release whose docker-compose.release.yml equals
    the deployed docker_compose_file line for line, or None. Lines compare as bytes, as
    pcverify's MatchCompose compares them: a release that is not UTF-8 matches nothing
    a JSON string can hold."""
    g = _lines(docker_compose_file.encode("utf-8", "surrogatepass"))
    for r in releases:
        c = r.content if isinstance(r.content, (bytes, bytearray)) else str(r.content).encode("utf-8", "surrogatepass")
        if _lines(bytes(c)) == g:
            return r.label
    return None
