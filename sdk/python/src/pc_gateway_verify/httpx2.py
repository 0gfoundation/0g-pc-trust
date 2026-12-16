"""The gateway check for httpx2, the HTTP library of openai 3.x and anthropic 2.x.

    import openai
    from pc_gateway_verify.httpx2 import Client

    client = openai.OpenAI(base_url="https://router-api.0g.ai/v1", api_key=..., http_client=Client())

Client and AsyncClient are httpx2.Client and httpx2.AsyncClient whose every connection
is held after the TLS handshake until the certificate it presents is attested;
otherwise it is closed before a byte of the request is written and the request fails
with httpx2.ConnectError, whose __cause__ is GatewayNotAttested. GatewayTransport and
AsyncGatewayTransport are the same check, for a client of your own."""

import httpx2 as _hx

from ._transport import AsyncTransportMixin, SyncTransportMixin, refuse_client_options, require_only_the_check
from .gateway.errors import GatewayError, GatewayNotAttested, GatewayRefused
from .gateway.live import GatewayVerifier

__all__ = ["Client", "AsyncClient", "GatewayTransport", "AsyncGatewayTransport", "GatewayVerifier",
           "GatewayError", "GatewayNotAttested", "GatewayRefused"]

_TRANSPORT_OPTIONS = ("domains", "verifier", "proxy", "verify", "cert", "trust_env", "http1", "http2", "limits")


class GatewayTransport(SyncTransportMixin, _hx.BaseTransport):
    _hx = _hx


class AsyncGatewayTransport(AsyncTransportMixin, _hx.AsyncBaseTransport):
    _hx = _hx


def _split(kwargs):
    refuse_client_options(kwargs)
    return {k: kwargs.pop(k) for k in _TRANSPORT_OPTIONS if k in kwargs}


class Client(_hx.Client):
    """httpx2.Client, checked. Takes GatewayTransport's options (domains, verifier, proxy,
    verify, cert, trust_env, http1, http2, limits) and the client's other options;
    transport, mounts and proxies are refused."""

    def __init__(self, **kwargs):
        t = _split(kwargs)
        super().__init__(transport=GatewayTransport(**t), trust_env=t.get("trust_env", True), **kwargs)
        require_only_the_check(self)


class AsyncClient(_hx.AsyncClient):
    """httpx2.AsyncClient, checked. Options as Client's."""

    def __init__(self, **kwargs):
        t = _split(kwargs)
        super().__init__(transport=AsyncGatewayTransport(**t), trust_env=t.get("trust_env", True), **kwargs)
        require_only_the_check(self)
