"""The OpenAI and Anthropic Python clients (both on httpx2; openai 3.x also takes an
httpx client) given a checked client: an attested gateway is used; otherwise the call
fails with the client's own connection error, whose cause chain names the gateway check,
and nothing reaches the server."""

import time

import anthropic
import openai
import pytest
from servers import CA, Gateway
from test_transport import DOMAIN, FakeVerifier, cause_chain

from pc_gateway_verify import httpx as on_httpx
from pc_gateway_verify.gateway.errors import GatewayNotAttested
from pc_gateway_verify.httpx2 import AsyncClient, Client

LIST = b'{"object":"list","data":[],"has_more":false,"first_id":null,"last_id":null}'


@pytest.fixture(scope="module")
def ca():
    return CA()


@pytest.fixture
def gw(ca, tmp_path):
    cert = ca.issue(DOMAIN)
    g = Gateway([cert.context(tmp_path, "gw")], routes={"/v1/models": (200, LIST)}).start()
    g.cert = cert
    yield g
    g.stop()


def http(ca, v, cls=Client):
    return cls(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False)


@pytest.mark.parametrize("cls", [Client, on_httpx.Client], ids=["httpx2", "httpx"])
def test_openai(ca, gw, cls):
    base = f"https://{DOMAIN}:{gw.port}/v1"
    ok = openai.OpenAI(base_url=base, api_key="k", http_client=http(ca, FakeVerifier({gw.cert.sha256}), cls), max_retries=0)
    assert list(ok.models.list()) == []

    bad = openai.OpenAI(base_url=base, api_key="k", http_client=http(ca, FakeVerifier(), cls), max_retries=0)
    with pytest.raises(openai.APIConnectionError) as ei:
        bad.models.list()
    assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
    time.sleep(0.2)
    assert gw.requests == [("GET", "/v1/models")]


def test_anthropic(ca, gw):
    base = f"https://{DOMAIN}:{gw.port}"
    ok = anthropic.Anthropic(base_url=base, api_key="k", http_client=http(ca, FakeVerifier({gw.cert.sha256})), max_retries=0)
    assert list(ok.models.list()) == []

    bad = anthropic.Anthropic(base_url=base, api_key="k", http_client=http(ca, FakeVerifier()), max_retries=0)
    with pytest.raises(anthropic.APIConnectionError) as ei:
        bad.models.list()
    assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
    time.sleep(0.2)
    assert gw.requests == [("GET", "/v1/models")]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_async_openai(ca, gw):
    base = f"https://{DOMAIN}:{gw.port}/v1"
    ok = openai.AsyncOpenAI(base_url=base, api_key="k", http_client=http(ca, FakeVerifier({gw.cert.sha256}), AsyncClient), max_retries=0)
    assert [m async for m in ok.models.list()] == []
    bad = openai.AsyncOpenAI(base_url=base, api_key="k", http_client=http(ca, FakeVerifier(), AsyncClient), max_retries=0)
    with pytest.raises(openai.APIConnectionError) as ei:
        await bad.models.list()
    assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
