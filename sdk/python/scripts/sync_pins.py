"""Copies the pinned files from their sources (tests/test_pins.py checks they agree):
contracts/deployments.json from this repository, and client/evidence/osimages.json
from a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
<repo>/.e2ee)."""

import os
import shutil
from pathlib import Path

here = Path(__file__).resolve().parent.parent
repo = here.parent.parent
e2ee = Path(os.environ.get("PC_E2EE_DIR") or repo / ".e2ee")
pkg = here / "src/pc_gateway_verify"
shutil.copyfile(repo / "contracts/deployments.json", pkg / "attest/pins/deployments.json")
shutil.copyfile(e2ee / "client/evidence/osimages.json", pkg / "dstack/pins/osimages.json")
print("pins synced")
