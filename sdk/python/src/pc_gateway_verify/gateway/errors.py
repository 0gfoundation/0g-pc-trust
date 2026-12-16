"""What a refused gateway connection raises. A checked transport raises its HTTP
library's ConnectError instead, with one of these as its __cause__."""


class GatewayError(Exception):
    """A connection to a gateway was refused before any request byte was sent on it."""


class GatewayRefused(GatewayError):
    """Refused by policy, before or without a verdict: not https, not a configured
    gateway, certificate verification turned off, an unsupported proxy, or a check that
    could not run."""


class GatewayNotAttested(GatewayError):
    """The certificate the gateway presented is not attested. .result is the LiveResult."""

    def __init__(self, domain: str, result):
        bad = [(i, s) for i, s in enumerate(result.steps) if s and s.outcome not in ("pass", "skipped")]
        why = "; ".join(f"V{i + 1} {s.outcome}: {s.detail}" for i, s in bad) or result.error or "unknown"
        super().__init__(f"{domain}: the certificate it serves ({result.cert_sha256 or '?'}) is not attested ({result.status}): {why}")
        self.result = result
