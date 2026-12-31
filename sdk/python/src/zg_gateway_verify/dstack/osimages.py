"""The stand-in's approved OS images (§8): a copy of 0g-pc-e2ee
client/evidence/osimages.json, which pcverify embeds, at the commit web.yml pins as
PCVERIFY_REF (scripts/sync_pins.py; tests/test_pins.py checks they agree)."""

import json
import re
from dataclasses import dataclass
from importlib import resources

_HEX48 = re.compile(r"[0-9a-f]{96}")


@dataclass(frozen=True)
class OsImage:
    name: str
    mrtd: str
    rtmr1: str
    rtmr2: str


def parse_os_images(text: str) -> list[OsImage]:
    images = json.loads(text).get("images")
    if not isinstance(images, list) or not images:
        raise ValueError("osimages.json: no images")
    out = []
    for im in images:
        for k in ("mrtd", "rtmr1", "rtmr2"):
            v = im.get(k)
            if not isinstance(v, str) or not _HEX48.fullmatch(v):
                raise ValueError(f"osimages.json: {im.get('name')}: {k} is not 48 bytes of lowercase hex")
        out.append(OsImage(im.get("name"), im["mrtd"], im["rtmr1"], im["rtmr2"]))
    return out


OS_IMAGES = parse_os_images(resources.files(__package__).joinpath("pins/osimages.json").read_text("utf-8"))


def match_os_image(images: list[OsImage], mr_td: bytes, rtmr1: bytes, rtmr2: bytes) -> str | None:
    """The stand-in V4: the name of the allowlisted image whose MRTD/RTMR1/RTMR2 equal
    the quote's, or None."""
    observed = [bytes(b).hex() for b in (mr_td, rtmr1, rtmr2)]
    if all(set(h) <= {"0"} for h in observed):
        return None
    for im in images:
        if [str(h).lower() for h in (im.mrtd, im.rtmr1, im.rtmr2)] == observed:
            return im.name
    return None
