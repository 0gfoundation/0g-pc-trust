"""Records pcverify's verdict on each capture case in tests/test_capture_parity.py, for
its EXPECTED table, and says where this verifier gives another.

Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
<repo>/.e2ee). pcverify's dcap package is internal to that module, so the recorder runs
from a directory it puts inside the checkout's client module, and removes afterwards.

    uv run python scripts/capture_parity.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(here / "tests"))

from e2ee import E2EE_DIR, MISSING  # noqa: E402
from test_capture_parity import DIVERGES, EXPECTED, cases, vector_capture, verdict  # noqa: E402

RECORDER = """package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
)

func main() {
	dir := os.Args[1]
	raw, _ := os.ReadFile(filepath.Join(dir, "quote.bin"))
	fb, _ := os.ReadFile(filepath.Join(dir, "floor.txt"))
	secs, _ := strconv.ParseInt(strings.TrimSpace(string(fb)), 10, 64)
	floor := time.Unix(secs, 0)
	names, _ := filepath.Glob(filepath.Join(dir, "cases", "*"))
	out := map[string]string{}
	for _, p := range names {
		b, _ := os.ReadFile(p)
		v := "pass"
		c, err := dcap.ParseCapture(b)
		if err == nil {
			_, err = dcap.VerifyArchived(raw, c, floor)
		}
		switch {
		case err == nil:
		case errors.Is(err, dcap.ErrCannotVerify):
			v = "incomplete"
		default:
			v = "fail"
		}
		out[filepath.Base(p)] = v
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
"""


def main():
    if MISSING:
        sys.exit(MISSING)
    raw, capture, floor = vector_capture()
    all_cases = cases(capture)
    work = Path(tempfile.mkdtemp())
    rec = E2EE_DIR / "client" / "zz_capture_parity_recorder"
    try:
        (work / "cases").mkdir()
        (work / "quote.bin").write_bytes(raw)
        (work / "floor.txt").write_text(str(floor))
        for name, b in all_cases.items():
            (work / "cases" / name).write_bytes(b)
        rec.mkdir()
        (rec / "main.go").write_text(RECORDER)
        env = dict(os.environ, GOFLAGS="-mod=readonly")
        res = subprocess.run(["go", "run", "./" + rec.name, str(work)], cwd=rec.parent, env=env,
                             capture_output=True, text=True, check=True)
        go = json.loads(res.stdout)
    finally:
        shutil.rmtree(rec, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)

    print("EXPECTED = {")
    for name in sorted(go):
        print(f"    {name!r}: {go[name]!r},")
    print("}")
    changed = sorted(n for n in go if EXPECTED.get(n) != go[n]) + sorted(set(EXPECTED) - set(go))
    differ = []
    for name in sorted(go):
        here_ = verdict(raw, all_cases[name], floor)
        if here_ != go[name] and name not in DIVERGES:
            differ.append(f"{name}: pcverify {go[name]}, here {here_}")
    print(f"\n{len(go)} cases; {len(changed)} differ from EXPECTED: {changed}", file=sys.stderr)
    print(f"{len(differ)} disagree with this verifier outside DIVERGES:", *differ, sep="\n  ", file=sys.stderr)


if __name__ == "__main__":
    main()
