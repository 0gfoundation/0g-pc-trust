"""0g-pc-e2ee, which two kinds of test need: the gateway-evidence vectors
(protocol/testdata/gateway-evidence) and the OS-image allowlist pcverify embeds
(client/evidence/osimages.json). CI checks it out at the commit web.yml pins as
PCVERIFY_REF, the pcverify whose conclusions the site shows, so the SDK is held to the
same rules. Locally: PC_E2EE_DIR=<checkout> pytest, or check it out into .e2ee at the
repository root.

Without it those tests are skipped; under CI they fail instead. A vector suite that
silently stops running is how two verifiers drift apart."""

import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
E2EE_DIR = Path(os.environ.get("PC_E2EE_DIR") or REPO_ROOT / ".e2ee").resolve()
VECTORS = E2EE_DIR / "protocol/testdata/gateway-evidence"

MISSING = "" if VECTORS.is_dir() else f"no 0g-pc-e2ee checkout at {E2EE_DIR}: set PC_E2EE_DIR (see sdk/python/README.md)"
CI = os.environ.get("CI", "").lower() not in ("", "0", "false")
if MISSING and CI:
    raise RuntimeError(MISSING)

needs_e2ee = pytest.mark.skipif(bool(MISSING), reason=MISSING or "-")
