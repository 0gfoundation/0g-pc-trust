// Records pcverify's verdict on each capture case in test/capture-cases.js, for its
// EXPECTED table, and says where this verifier gives another.
//
// Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
// <repo>/.e2ee). pcverify's dcap package is internal to that module, so the recorder
// runs from a directory it puts inside the checkout's client module, and removes
// afterwards.
//
//     node scripts/capture-parity.mjs

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { E2EE_DIR, skipWithoutE2ee } from '../test/e2ee.js';
import { DIVERGES, EXPECTED, cases, vectorCapture, verdict } from '../test/capture-cases.js';

const RECORDER = `package main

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
`;

if (skipWithoutE2ee) {
  console.error(skipWithoutE2ee);
  process.exit(1);
}
const { raw, capture, floor } = vectorCapture();
const all = cases(capture);
const work = mkdtempSync(join(tmpdir(), 'capture-parity-'));
const rec = join(E2EE_DIR, 'client', 'zz_capture_parity_recorder');
let go;
try {
  mkdirSync(join(work, 'cases'));
  writeFileSync(join(work, 'quote.bin'), raw);
  writeFileSync(join(work, 'floor.txt'), String(floor));
  for (const [name, b] of all) writeFileSync(join(work, 'cases', name), b);
  mkdirSync(rec);
  writeFileSync(join(rec, 'main.go'), RECORDER);
  const out = execFileSync('go', ['run', './zz_capture_parity_recorder', work], {
    cwd: join(E2EE_DIR, 'client'),
    env: { ...process.env, GOFLAGS: '-mod=readonly' },
    encoding: 'utf8',
    maxBuffer: 1 << 24,
  });
  go = JSON.parse(out);
} finally {
  rmSync(rec, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
}

const names = Object.keys(go).sort();
console.log('export const EXPECTED = {');
for (const n of names) console.log(`  ${n}: '${go[n]}',`);
console.log('};');
const changed = [...names.filter((n) => EXPECTED[n] !== go[n]), ...Object.keys(EXPECTED).filter((n) => !(n in go))].sort();
const differ = names
  .filter((n) => !(n in DIVERGES))
  .map((n) => [n, verdict(raw, all.get(n), floor)])
  .filter(([n, here]) => here !== go[n])
  .map(([n, here]) => `${n}: pcverify ${go[n]}, here ${here}`);
console.error(`\n${names.length} cases; ${changed.length} differ from EXPECTED: ${changed.join(', ')}`);
console.error(`${differ.length} disagree with this verifier outside DIVERGES:${differ.map((d) => `\n  ${d}`).join('')}`);
