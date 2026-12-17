// Records pcverify's V6 verdict on each app-compose case in test/appcompose-cases.js,
// for its EXPECTED table, and says where this verifier gives another.
//
// Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
// <repo>/.e2ee). The recorder runs from a directory it puts inside the checkout's
// client module, and removes afterwards.
//
//     node scripts/appcompose-parity.mjs

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { E2EE_DIR, skipWithoutE2ee } from '../test/e2ee.js';
import { DIVERGES, EXPECTED, cases, releases, vectorAppCompose, verdict } from '../test/appcompose-cases.js';

// checkCodeIdentityArchived's V6 past the registry and the release list's loading
// (client/evidence/archive.go), on an app-compose whose digest is the compose hash.
const RECORDER = `package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

func main() {
	dir := os.Args[1]
	var releases []evidence.ExpectedCompose
	rels, _ := filepath.Glob(filepath.Join(dir, "releases", "*"))
	for _, p := range rels {
		b, _ := os.ReadFile(p)
		releases = append(releases, evidence.ExpectedCompose{Label: filepath.Base(p), Content: b})
	}
	names, _ := filepath.Glob(filepath.Join(dir, "cases", "*"))
	out := map[string]string{}
	for _, p := range names {
		raw, _ := os.ReadFile(p)
		ac, err := evidence.VerifyAppCompose(raw, sha256.Sum256(raw))
		v := ""
		switch {
		case errors.Is(err, evidence.ErrNoDockerCompose):
			v = "no docker-compose"
		case err != nil:
			v = "incomplete"
		default:
			if label, err := evidence.MatchCompose([]byte(ac.DockerComposeFile), releases); err != nil {
				v = "unreleased"
			} else {
				v = "release " + label
			}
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
const { raw, releaseYml } = vectorAppCompose();
const all = cases(raw);
const rels = releases(releaseYml);
if (rels.map((r) => r.label).join() !== rels.map((r) => r.label).sort().join()) throw new Error('MatchCompose tries the releases sorted by label');
const work = mkdtempSync(join(tmpdir(), 'appcompose-parity-'));
const rec = join(E2EE_DIR, 'client', 'zz_appcompose_parity_recorder');
let go;
try {
  mkdirSync(join(work, 'cases'));
  mkdirSync(join(work, 'releases'));
  for (const [name, b] of all) writeFileSync(join(work, 'cases', name), b);
  for (const r of rels) writeFileSync(join(work, 'releases', r.label), r.content);
  mkdirSync(rec);
  writeFileSync(join(rec, 'main.go'), RECORDER);
  const out = execFileSync('go', ['run', './zz_appcompose_parity_recorder', work], {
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
  .map((n) => [n, verdict(all.get(n), releaseYml)])
  .filter(([n, here]) => here !== go[n])
  .map(([n, here]) => `${n}: pcverify ${go[n]}, here ${here}`);
console.error(`\n${names.length} cases; ${changed.length} differ from EXPECTED: ${changed.join(', ')}`);
console.error(`${differ.length} disagree with this verifier outside DIVERGES:${differ.map((d) => `\n  ${d}`).join('')}`);
