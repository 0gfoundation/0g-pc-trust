# python examples/proxy_chat.py  (ZG_API_KEY, RELEASES_DIR; HTTPS_PROXY and NO_PROXY,
# or PROXY=http://host:port; optionally MODEL)
#
# The same call as openai_chat.py, from a network that reaches the internet only through
# an HTTP CONNECT proxy. Two kinds of traffic go through it:
#
#   1. the gateway itself: the request, and the verifier's reads of the gateway (its
#      certificate, /evidences/). That is the client's `proxy`.
#   2. the chain, Intel PCS and the CA's revocation list (plain http, port 80), which the
#      verifier reads. That is the verifier's `proxy`.
#
# Without `proxy`, both read HTTPS_PROXY / ALL_PROXY / NO_PROXY, as httpx does
# (trust_env=False turns that off); the revocation list goes through HTTP_PROXY if it is set. A verifier you make yourself needs the same proxy as
# the client: the client passes its own only to the verifier it makes.
#
# TLS still runs between this process and the gateway's CVM, inside the tunnel: the
# proxy relays ciphertext, and the certificate checked is the gateway's own. A proxy
# that opens TLS (corporate TLS inspection) shows its own certificate instead, and every
# request is refused before a byte of it is written, even when this machine trusts the
# proxy's CA. Such a network has to exempt the gateway domains from inspection. SOCKS
# proxies are refused.

import os
import pathlib
import sys

import openai

from pc_gateway_verify import GatewayRefused, GatewayVerifier, Release
from pc_gateway_verify.httpx2 import Client

GATEWAY = "router-api.0g.ai"
proxy = os.environ.get("PROXY")  # None: the environment's

releases = None
if os.environ.get("RELEASES_DIR"):
    releases = [Release(p.stem, p.read_bytes()) for p in sorted(pathlib.Path(os.environ["RELEASES_DIR"]).glob("*.yml"))]

try:
    # Refuses a proxy that would bypass the check (SOCKS) before connecting anywhere.
    verifier = GatewayVerifier(releases=releases, proxy=proxy)
    http = Client(domains=[GATEWAY], verifier=verifier, proxy=proxy)
except GatewayRefused as e:
    print(e, file=sys.stderr)
    sys.exit(2)

with http:
    client = openai.OpenAI(base_url=f"https://{GATEWAY}/v1", api_key=os.environ["ZG_API_KEY"], http_client=http)
    try:
        r = client.chat.completions.create(
            model=os.environ.get("MODEL", "glm-5"), messages=[{"role": "user", "content": "Say hi."}])
    except openai.APIConnectionError as e:
        cause = e
        while cause.__cause__ is not None:
            cause = cause.__cause__
        print(cause, file=sys.stderr)
        sys.exit(1)
    print(r.choices[0].message.content)
