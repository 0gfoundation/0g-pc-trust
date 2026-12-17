"""The gateway check for httpx, the HTTP library of openai and anthropic before they moved to httpx2.

    import openai
    from pc_gateway_verify.httpx import Client

    client = openai.OpenAI(base_url="https://router-api.0g.ai/v1", api_key=..., http_client=Client())

Client and AsyncClient are httpx.Client and httpx.AsyncClient whose every connection
is held after the TLS handshake until the certificate it presents is attested;
otherwise it is closed before a byte of the request is written and the request fails
with httpx.ConnectError, whose __cause__ is GatewayNotAttested (httpx.ConnectTimeout and
GatewayCheckTimeout when the check outlasts the connect timeout). GatewayTransport and
AsyncGatewayTransport are the same check, for a client of your own (give them the
proxy, not the client); check_client says whether such a client sends everything
through them."""

import httpx as _hx

from ._transport import AsyncTransportMixin, SyncTransportMixin, refuse_client_options
from ._transport import check_client as _check_client
from .gateway.errors import GatewayCheckTimeout, GatewayError, GatewayNotAttested, GatewayRefused
from .gateway.live import GatewayVerifier

__all__ = ["Client", "AsyncClient", "GatewayTransport", "AsyncGatewayTransport", "check_client", "GatewayVerifier",
           "GatewayCheckTimeout", "GatewayError", "GatewayNotAttested", "GatewayRefused"]

# Every option GatewayTransport takes: given to Client, they go to the transport, the
# rest to the library's client. retries, local_address and socket_options are the
# transport's alone (the library's client has no such parameter).
_TRANSPORT_OPTIONS = ("domains", "verifier", "proxy", "verify", "cert", "trust_env", "http1", "http2", "limits",
                      "retries", "local_address", "socket_options")


class GatewayTransport(SyncTransportMixin, _hx.BaseTransport):
    _hx = _hx


class AsyncGatewayTransport(AsyncTransportMixin, _hx.AsyncBaseTransport):
    _hx = _hx


def check_client(client):
    """client, if every request it makes passes the check: a httpx.Client whose transport
    is GatewayTransport, or a httpx.AsyncClient whose transport is AsyncGatewayTransport,
    with nothing mounted. Raises TypeError otherwise. For a client of your own make:

        client = check_client(httpx.Client(transport=GatewayTransport(proxy=...), ...))

    The proxy goes to the transport. Given to the client (`proxy=`, `mounts=`, or httpx
    0.27's `proxies=`), it mounts an unchecked transport that every request takes
    instead, without an error."""
    is_async = isinstance(client, _hx.AsyncClient)
    return _check_client(client, AsyncGatewayTransport if is_async else GatewayTransport)


def _split(kwargs):
    refuse_client_options(kwargs)
    return {k: kwargs.pop(k) for k in _TRANSPORT_OPTIONS if k in kwargs}


class Client(_hx.Client):
    """httpx.Client, checked. Takes GatewayTransport's options (domains, verifier, proxy,
    verify, cert, trust_env, http1, http2, limits, retries, local_address,
    socket_options) and the client's other options; transport, mounts and proxies are
    refused."""

    def __init__(self, **kwargs):
        t = _split(kwargs)
        super().__init__(transport=GatewayTransport(**t), trust_env=t.get("trust_env", True), **kwargs)
        check_client(self)


class AsyncClient(_hx.AsyncClient):
    """httpx.AsyncClient, checked. Options as Client's."""

    def __init__(self, **kwargs):
        t = _split(kwargs)
        super().__init__(transport=AsyncGatewayTransport(**t), trust_env=t.get("trust_env", True), **kwargs)
        check_client(self)
