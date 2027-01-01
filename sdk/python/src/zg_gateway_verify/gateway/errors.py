"""What a refused gateway connection raises. A checked transport raises its HTTP
library's ConnectError instead (ConnectTimeout for GatewayCheckTimeout), with one of
these as its __cause__."""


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
        findings = [f"V{i + 1} {s.outcome}: {s.detail}" for i, s in bad]
        rc = result.revocation
        if rc and rc.state == "revoked":
            findings.insert(0, rc.detail)
        elif rc and rc.state != "not_revoked":
            findings.append(f"whether its CA revoked it is not known: {rc.detail}")
        if result.registry_replaced:
            findings.append(result.registry_replaced.detail)
        why = "; ".join(findings) or result.error or "unknown"
        super().__init__(f"{domain}: the certificate it serves ({result.cert_sha256 or '?'}) is not attested ({result.status}): {why}")
        self.result = result


class GatewayCheckTimeout(GatewayError):
    """The check did not finish within the time the connection had: the client's
    connect timeout, counted from the start of the TLS handshake. The check goes on
    without the connection, and an attested verdict is kept, so a retry can use it."""

    def __init__(self, domain: str, timeout: float):
        super().__init__(f"{domain}: the check of its certificate did not finish within the connect timeout "
                         f"({timeout:.3g} s); it goes on, and a retry uses its verdict")
        self.domain, self.timeout = domain, timeout
