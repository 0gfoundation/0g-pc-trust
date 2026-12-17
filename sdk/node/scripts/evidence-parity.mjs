// Records what pcverify reads in each case of test/evidence-cases.js, for its EXPECTED
// table, and says where this verifier reads something else.
//
// Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
// <repo>/.e2ee). The functions it records are unexported, so the recorder is a test
// file it puts inside the checkout's client/evidence package, and removes afterwards.
//
//     node scripts/evidence-parity.mjs

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { E2EE_DIR, skipWithoutE2ee } from '../test/e2ee.js';
import { DIVERGES, EXPECTED, cases, reading, vectorFiles } from '../test/evidence-cases.js';

// parseCertChain (V1), attest.DecodeQuoteResponse (V2), eventLogOf and replayRTMR3's
// replay (V5), parseKeyProvider (V6). The same recorder as the Python SDK's
// (sdk/python/scripts/evidence_parity.py).
const RECORDER = `package evidence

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
`;

if (skipWithoutE2ee) {
  console.error(skipWithoutE2ee);
  process.exit(1);
}
const { pem, quoteJson } = vectorFiles();
const all = cases(pem, quoteJson);
const work = mkdtempSync(join(tmpdir(), 'evidence-parity-'));
const rec = join(E2EE_DIR, 'client', 'evidence', 'zz_sdk_evidence_parity_recorder_test.go');
let go;
try {
  mkdirSync(join(work, 'cases'));
  for (const [name, b] of all) writeFileSync(join(work, 'cases', name), b);
  writeFileSync(rec, RECORDER);
  execFileSync('go', ['test', '-count=1', '-run', '^TestZZSDKEvidenceParityRecorder$', './evidence/'], {
    cwd: join(E2EE_DIR, 'client'),
    env: { ...process.env, GOFLAGS: '-mod=readonly', ZZ_SDK_EVIDENCE_PARITY: work },
    encoding: 'utf8',
    maxBuffer: 1 << 24,
  });
  go = JSON.parse(readFileSync(join(work, 'out.json'), 'utf8'));
} finally {
  rmSync(rec, { force: true });
  rmSync(work, { recursive: true, force: true });
}

const names = Object.keys(go).sort();
console.log('export const EXPECTED = {');
for (const n of names) console.log(`  ${n}: '${go[n]}',`);
console.log('};');
const changed = [...names.filter((n) => EXPECTED[n] !== go[n]), ...Object.keys(EXPECTED).filter((n) => !(n in go))].sort();
const differ = names
  .filter((n) => !(n in DIVERGES))
  .map((n) => [n, reading(n, all.get(n))])
  .filter(([n, here]) => here !== go[n])
  .map(([n, here]) => `${n}: pcverify ${go[n]}, here ${here}`);
console.error(`\n${names.length} cases; ${changed.length} differ from EXPECTED: ${changed.join(', ')}`);
console.error(`${differ.length} disagree with this verifier outside DIVERGES:${differ.map((d) => `\n  ${d}`).join('')}`);
