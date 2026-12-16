# python examples/openai_chat.py  (ZG_API_KEY, RELEASES_DIR; optionally MODEL)
#
# The OpenAI client, sending only over connections that end in an attested gateway.
# openai 3.x is built on httpx2; for an older openai (on httpx), import Client from
# pc_gateway_verify.httpx instead.
#
# RELEASES_DIR: until mainnet has a registry, the check compares the gateway's compose
# with the published releases (V6), and this prototype does not read that list itself.
# Put each release's docker-compose.release.yml there as <release tag>.yml. Without
# them every mainnet check is incomplete, and every request is refused.

import os
import pathlib
import sys

import openai

from pc_gateway_verify import GatewayVerifier, Release
from pc_gateway_verify.httpx2 import Client

GATEWAY = "router-api.0g.ai"

releases = None
if os.environ.get("RELEASES_DIR"):
    releases = [Release(p.stem, p.read_bytes()) for p in sorted(pathlib.Path(os.environ["RELEASES_DIR"]).glob("*.yml"))]

# Accepts this host only; any other is refused before connecting.
with Client(domains=[GATEWAY], verifier=GatewayVerifier(releases=releases)) as http:
    client = openai.OpenAI(base_url=f"https://{GATEWAY}/v1", api_key=os.environ["ZG_API_KEY"], http_client=http)
    try:
        r = client.chat.completions.create(
            model=os.environ.get("MODEL", "glm-5"), messages=[{"role": "user", "content": "Say hi."}])
    except openai.APIConnectionError as e:
        # A refused gateway: the connection error's cause chain ends in GatewayNotAttested
        # (or GatewayRefused), which says why.
        cause = e
        while cause.__cause__ is not None:
            cause = cause.__cause__
        print(cause, file=sys.stderr)
        sys.exit(1)
    print(r.choices[0].message.content)
