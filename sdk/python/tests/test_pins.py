"""The pinned copies under src/pc_gateway_verify/*/pins, and the domain list, must equal
their sources: the SDK, the site and pcverify judge by the same deployments, OS images
and domains."""

import json
from importlib import resources

from e2ee import E2EE_DIR, REPO_ROOT, needs_e2ee

from pc_gateway_verify.gateway.domains import DOMAIN_ENVIRONMENTS


def pin(pkg, name):
    return resources.files(pkg).joinpath(f"pins/{name}").read_bytes()


def test_deployments_pin_equals_contracts_deployments_json():
    want = (REPO_ROOT / "contracts/deployments.json").read_bytes()
    assert pin("pc_gateway_verify.attest", "deployments.json") == want, "differs: run scripts/sync_pins.py"


@needs_e2ee
def test_osimages_pin_equals_0g_pc_e2ee():
    want = (E2EE_DIR / "client/evidence/osimages.json").read_bytes()
    assert pin("pc_gateway_verify.dstack", "osimages.json") == want, "differs: run scripts/sync_pins.py"


def test_domain_environments_is_web_domains_json_inverted():
    site = json.loads((REPO_ROOT / "web/src/lib/domains.json").read_text())
    assert DOMAIN_ENVIRONMENTS == {domain: env for env, domain in site.items()}

