// app-compose.json, the document dstack's compose hash is the SHA-256 of, and the
// §8 stand-in's comparison of its docker_compose_file with a published release.
//
// Its digest is all that authenticates it, so whoever deploys the gateway writes it,
// and it is read here as pcverify reads it (0g-pc-e2ee client/evidence
// VerifyAppCompose): with encoding/json into a struct of three fields, then
// strings.TrimSpace on the compose file. test/appcompose-cases.js holds the cases that
// tell readings apart.

import { createHash } from 'node:crypto';
import * as go from '../attest/go.js';

// json.Unmarshal(raw, &AppCompose{}): names match case-insensitively, a repeated one is
// read again over the last, null leaves a field as it was, and the other members are
// not read beyond being JSON.
function decode(raw) {
  const v = go.loads(raw);
  const ac = { name: '', dockerComposeFile: '', allowedEnvs: null };
  if (v === null) return ac;
  if (!(v instanceof go.Obj)) throw new go.Bad('not an object');
  let envs = null;
  for (const [f, x] of go.members(v, 'name', 'docker_compose_file', 'allowed_envs')) {
    if (f === 'name') ac.name = go.string(x, ac.name, 'name');
    else if (f === 'docker_compose_file') ac.dockerComposeFile = go.string(x, ac.dockerComposeFile, 'docker_compose_file');
    else envs = go.sliceOf(x, envs, (e, old) => go.string(e, old, 'allowed_envs[]'), () => '', 'allowed_envs');
  }
  ac.allowedEnvs = envs === null ? null : [...envs];
  return ac;
}

/**
 * An app-compose.json checked against the compose hash the quote binds: the members
 * pcverify reads (name, dockerComposeFile, allowedEnvs), with error saying why it would
 * not decode, or noDockerCompose that it decoded with no compose file to compare.
 */
export function verifyAppCompose(raw, composeHash) {
  const got = createHash('sha256').update(raw).digest();
  if (!got.equals(Buffer.from(composeHash))) {
    return { error: `app-compose digest ${got.toString('hex')} does not match the compose_hash ${Buffer.from(composeHash).toString('hex')}` };
  }
  let ac;
  try {
    ac = decode(raw);
  } catch (e) {
    if (!(e instanceof go.Bad)) throw e;
    return { error: `app-compose is not valid JSON: ${e.message}` };
  }
  return go.trimSpace(ac.dockerComposeFile) === '' ? { ...ac, noDockerCompose: true } : ac;
}

// splitLines, on bytes: latin1 is one char per byte, so lines compare byte for byte.
const lines = (b) => {
  const l = Buffer.from(b).toString('latin1').replaceAll('\r\n', '\n').split('\n');
  if (l.length > 0 && l[l.length - 1] === '') l.pop();
  return l;
};

/**
 * The stand-in V6: the label of the release whose docker-compose.release.yml equals the
 * deployed docker_compose_file line for line, or null. releases: [{ label, content }].
 * Lines compare as bytes, as pcverify's MatchCompose compares them: a release that is
 * not UTF-8 matches nothing a JSON string can hold.
 */
export function matchCompose(dockerComposeFile, releases) {
  const g = lines(Buffer.from(dockerComposeFile, 'utf8'));
  for (const r of releases) {
    const w = lines(Buffer.isBuffer(r.content) || r.content instanceof Uint8Array ? r.content : Buffer.from(String(r.content), 'utf8'));
    if (g.length === w.length && g.every((x, i) => x === w[i])) return r.label;
  }
  return null;
}
