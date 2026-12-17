"""Records what pcverify reads in each case of tests/test_evidence_parity.py, for its
EXPECTED table, and says where this verifier reads something else.

Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
<repo>/.e2ee). The functions it records are unexported, so the recorder is a test file
it puts inside the checkout's client/evidence package, and removes afterwards.

    uv run python scripts/evidence_parity.py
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
from test_evidence_parity import DIVERGES, EXPECTED, cases, reading, vector_files  # noqa: E402

# parseCertChain (V1), attest.DecodeQuoteResponse (V2), eventLogOf and replayRTMR3's
# replay (V5), parseKeyProvider (V6).
RECORDER = """package evidence

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

func TestZZSDKEvidenceParityRecorder(t *testing.T) {
	dir := os.Getenv("ZZ_SDK_EVIDENCE_PARITY")
	if dir == "" {
		t.Skip("the SDKs' parity recorder")
	}
	names, _ := filepath.Glob(filepath.Join(dir, "cases", "*"))
	out := map[string]string{}
	for _, p := range names {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = zzSDKParityReading(filepath.Base(p), b)
	}
	j, _ := json.Marshal(out)
	if err := os.WriteFile(filepath.Join(dir, "out.json"), j, 0o644); err != nil {
		t.Fatal(err)
	}
}

func zzSDKParityShort(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func zzSDKParityReading(name string, b []byte) string {
	switch {
	case strings.HasPrefix(name, "cert_"):
		chain, err := parseCertChain(b)
		if err != nil {
			return "error"
		}
		return fmt.Sprintf("%d %s", len(chain), zzSDKParityShort(chain[0].Raw))
	case strings.HasPrefix(name, "quote_"):
		raw, err := attest.DecodeQuoteResponse(b)
		if err != nil {
			return "error"
		}
		return fmt.Sprintf("ok %d %s", len(raw), zzSDKParityShort(raw))
	case strings.HasPrefix(name, "log_"):
		entries, err := eventLogOf(b)
		if errors.Is(err, ErrNoEventLog) {
			return "none"
		} else if err != nil {
			return "error"
		}
		// replayRTMR3's replay, to learn what the log replays to; then replayRTMR3
		// itself must accept that.
		var mr [RTMRLen]byte
		for _, e := range entries {
			if e.IMR != 3 {
				continue
			}
			payload, err := hex.DecodeString(e.Payload)
			if err != nil {
				return "error"
			}
			d := EventDigest(e.EventType, e.Event, payload)
			h := sha512.New384()
			h.Write(mr[:])
			h.Write(d[:])
			copy(mr[:], h.Sum(nil))
		}
		log, err := replayRTMR3(b, mr)
		if err != nil {
			return "recorder: " + err.Error()
		}
		return fmt.Sprintf("ok %d %x", len(log), mr[:8])
	case strings.HasPrefix(name, "kp_"):
		kp, err := parseKeyProvider(b)
		if err != nil {
			return "error"
		}
		return kp.Kind + " " + kp.ID
	}
	return "recorder: unknown case"
}
"""


def main():
    if MISSING:
        sys.exit(MISSING)
    all_cases = cases(*vector_files())
    work = Path(tempfile.mkdtemp())
    rec = E2EE_DIR / "client" / "evidence" / "zz_sdk_evidence_parity_recorder_test.go"
    try:
        (work / "cases").mkdir()
        for name, b in all_cases.items():
            (work / "cases" / name).write_bytes(b)
        rec.write_text(RECORDER)
        env = dict(os.environ, GOFLAGS="-mod=readonly", ZZ_SDK_EVIDENCE_PARITY=str(work))
        res = subprocess.run(["go", "test", "-count=1", "-run", "^TestZZSDKEvidenceParityRecorder$", "./evidence/"],
                             cwd=E2EE_DIR / "client", env=env, capture_output=True, text=True)
        if res.returncode:
            sys.exit(f"the recorder failed:\n{res.stdout}{res.stderr}")
        go = json.loads((work / "out.json").read_text())
    finally:
        rec.unlink(missing_ok=True)
        shutil.rmtree(work, ignore_errors=True)

    print("EXPECTED = {")
    for name in sorted(go):
        print(f"    {name!r}: {go[name]!r},")
    print("}")
    changed = sorted(n for n in go if EXPECTED.get(n) != go[n]) + sorted(set(EXPECTED) - set(go))
    differ = []
    for name in sorted(go):
        here_ = reading(name, all_cases[name])
        if here_ != go[name] and name not in DIVERGES:
            differ.append(f"{name}: pcverify {go[name]}, here {here_}")
    print(f"\n{len(go)} cases; {len(changed)} differ from EXPECTED: {changed}", file=sys.stderr)
    print(f"{len(differ)} disagree with this verifier outside DIVERGES:", *differ, sep="\n  ", file=sys.stderr)


if __name__ == "__main__":
    main()
