"""The command-line check: its exit codes, and that a configuration it refuses is refused
before connecting anywhere."""

import json

import pytest

from pc_gateway_verify import __main__ as cli
from pc_gateway_verify.gateway.errors import GatewayNotAttested
from pc_gateway_verify.gateway.live import GatewayVerifier, LiveResult
from pc_gateway_verify.gateway.record import RecordResult, fail, pass_

SHA = "ab" * 32


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def no_connection(self, domain, port=443):
        raise AssertionError(f"connected to {domain}")

    monkeypatch.setattr(GatewayVerifier, "handshake", no_connection)


def verdict(status, steps):
    rec = RecordResult(SHA, "cd" * 32, steps=list(steps), outcome={"attested": "pass"}.get(status, "fail"),
                       compose_hash="ef" * 32, release="release-x")
    return LiveResult("router-api.0g.ai", SHA, 1, status=status, record=rec)


def test_usage(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main([])
    assert ei.value.code == 2
    with pytest.raises(SystemExit) as ei:
        cli.main(["router-api.0g.ai", "--release", "no-equals-sign"])
    assert ei.value.code == 2
    assert "LABEL=FILE" in capsys.readouterr().err


def test_refused_configuration_connects_nowhere(capsys):
    assert cli.main(["router-api.0g.ai", "--proxy", "socks5://127.0.0.1:1"]) == 2
    assert "socks5" in capsys.readouterr().err
    assert cli.main(["example.com"]) == 1
    assert "pass env" in capsys.readouterr().out
    assert cli.main(["router-api.0g.ai", "--env", "staging"]) == 1
    assert "mainnet registry" in capsys.readouterr().out


def test_release_file(tmp_path, monkeypatch):
    f = tmp_path / "compose.yml"
    f.write_text("services: {}\n")
    seen = {}

    def ensure(self, domain, cert_sha256=None):
        seen["releases"] = self.releases
        return verdict("attested", [pass_("ok")] * 6)

    monkeypatch.setattr(GatewayVerifier, "ensure", ensure)
    assert cli.main(["router-api.0g.ai", "--release", f"release-x={f}"]) == 0
    [r] = seen["releases"]
    assert (r.label, r.content) == ("release-x", b"services: {}\n")


def test_exit_code_follows_the_verdict(monkeypatch, capsys):
    def attested(self, domain, cert_sha256=None):
        return verdict("attested", [pass_("ok")] * 6)

    def failed(self, domain, cert_sha256=None):
        raise GatewayNotAttested(domain, verdict("attestation_failed", [pass_("ok"), fail("revoked")]))

    monkeypatch.setattr(GatewayVerifier, "ensure", attested)
    assert cli.main(["router-api.0g.ai"]) == 0
    out = capsys.readouterr().out
    assert out.rstrip().endswith("ATTESTED") and "release-x" in out

    monkeypatch.setattr(GatewayVerifier, "ensure", failed)
    assert cli.main(["router-api.0g.ai", "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "attestation_failed"
    assert doc["steps"][1] == {"outcome": "fail", "detail": "revoked"}
    assert doc["record"]["compose_hash"] == "ef" * 32
