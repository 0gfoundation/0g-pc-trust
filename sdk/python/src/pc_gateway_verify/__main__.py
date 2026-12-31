"""pc-gateway-verify <domain> [--env staging|mainnet] [--rpc-url URL] [--proxy URL]
                             [--release LABEL=FILE ...] [--json]

Checks the certificate <domain> serves now, as a checked client does before sending a
request. --proxy: an HTTP CONNECT proxy for every connection (the gateway, the chain,
Intel PCS, the CA's CRL); without it HTTPS_PROXY / ALL_PROXY / NO_PROXY are read, as
httpx reads them.
--release: an approved compose (docker-compose.release.yml) for the stand-in's V6,
where the registry does not decide; reading the published list is not implemented.
Exit: 0 attested, 1 not, 2 usage."""

import argparse
import dataclasses
import json
import sys

from .dstack.appcompose import Release
from .gateway.errors import GatewayError, GatewayNotAttested
from .gateway.live import GatewayVerifier, LiveResult
from .gateway.record import STEPS


def _release(arg: str) -> Release:
    label, sep, path = arg.partition("=")
    if not sep or not label or not path:
        raise argparse.ArgumentTypeError(f"--release takes LABEL=FILE, not {arg!r}")
    try:
        with open(path, "rb") as f:
            return Release(label, f.read())
    except OSError as e:
        raise argparse.ArgumentTypeError(f"--release {label}: {e}") from e


def _jsonable(v):
    if dataclasses.is_dataclass(v) and not isinstance(v, type):
        return {f.name: _jsonable(getattr(v, f.name)) for f in dataclasses.fields(v)}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    return v


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pc-gateway-verify", description=__doc__.split("\n\n", 1)[1],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("domain")
    p.add_argument("--env", choices=("staging", "mainnet"))
    p.add_argument("--rpc-url")
    p.add_argument("--proxy")
    p.add_argument("--release", action="append", type=_release, metavar="LABEL=FILE")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)

    domain = a.domain.lower()
    try:
        v = GatewayVerifier(env=a.env, rpc_url=a.rpc_url, proxy=a.proxy, releases=a.release)
    except (ValueError, GatewayError) as e:
        print(e, file=sys.stderr)
        return 2
    try:
        r = v.ensure(domain)
    except GatewayNotAttested as e:
        r = e.result
    except Exception as e:  # no verdict: the handshake failed, or the configuration is refused
        r = LiveResult(domain, "", 0, error=str(e))

    if a.json:
        print(json.dumps(_jsonable(r) | {"steps": _jsonable(r.steps)}, indent=2))
    else:
        print(f"{domain}  certificate {r.cert_sha256 or '?'}")
        for name, s in zip(STEPS, r.steps):
            if s:
                print(f"  {name}  {s.outcome:<10} {s.detail}")
        if r.revocation:
            print(f"  CA revocation  {r.revocation.state}: {r.revocation.detail}")
        if r.registry_replaced:
            print(f"  registry: {r.registry_replaced.detail}")
        if r.error:
            print(f"  error: {r.error}")
        rec = r.record
        for key, label in (("compose_hash", "compose hash"), ("release", "release"), ("os_image", "OS image"),
                           ("app_id", "app id"), ("instance_id", "instance id")):
            if rec and getattr(rec, key):
                print(f"  {label:<13} {getattr(rec, key)}")
        print(r.status.upper())
    return 0 if r.status == "attested" else 1


if __name__ == "__main__":
    sys.exit(main())
