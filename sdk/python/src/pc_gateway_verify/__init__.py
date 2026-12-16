"""pc-gateway-verify — prototype.

    import openai
    from pc_gateway_verify.httpx2 import Client      # openai 3.x / anthropic 2.x
    # from pc_gateway_verify.httpx import Client     # older clients, on httpx

    client = openai.OpenAI(base_url="https://router-api.0g.ai/v1", api_key=..., http_client=Client())

Every connection the client opens is held after the TLS handshake until the certificate
it presents is attested; otherwise the connection is closed and the request fails, its
cause a GatewayNotAttested. Nothing of the request is sent before.

Layers: attest/ (TDX quotes, DCAP, the registry, X.509: no runtime, nothing
gateway-specific), dstack/ (the runtime's evidence format; tapp would sit beside it),
gateway/ (this SDK: the V1–V6 record check, live and archived)."""

from .attest.registry import DEPLOYMENTS, Registry
from .dstack.appcompose import Release
from .dstack.osimages import OS_IMAGES, OsImage
from .gateway.archive import verify_archived_cert
from .gateway.domains import DOMAIN_ENVIRONMENTS
from .gateway.errors import GatewayCheckTimeout, GatewayError, GatewayNotAttested, GatewayRefused
from .gateway.live import GatewayVerifier, LiveResult
from .gateway.record import STEPS, Config, verify_record
from .gateway.store import DirStore, MapStore

__all__ = [
    "DEPLOYMENTS", "DOMAIN_ENVIRONMENTS", "OS_IMAGES", "STEPS", "Config", "DirStore", "GatewayCheckTimeout", "GatewayError",
    "GatewayNotAttested", "GatewayRefused", "GatewayVerifier", "LiveResult", "MapStore", "OsImage", "Registry",
    "Release", "verify_archived_cert", "verify_record",
]
