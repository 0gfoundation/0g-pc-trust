#!/usr/bin/env node
// 0g-gateway-verify <domain> [--env staging|mainnet] [--rpc-url URL] [--proxy URL|env] [--json]
// Checks the certificate <domain> serves now, as the dispatcher would before sending.
// --proxy URL|env: an HTTP CONNECT proxy for every connection (the gateway, the chain,
// Intel PCS, the CA's CRL, GitHub); env reads HTTPS_PROXY / NO_PROXY. Exit: 0 attested, 1 not, 2 usage.

import { EnvHttpProxyAgent, ProxyAgent, setGlobalDispatcher } from 'undici';
import { GatewayVerifier, STEPS } from '../src/index.js';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args.splice(i, 2)[1] : undefined;
};
const env = opt('--env');
const rpcUrl = opt('--rpc-url');
const proxy = opt('--proxy');
const json = args.includes('--json') && args.splice(args.indexOf('--json'), 1);
if (args.length !== 1) {
  console.error('usage: 0g-gateway-verify <domain> [--env staging|mainnet] [--rpc-url URL] [--proxy URL|env] [--json]');
  process.exit(2);
}
const domain = args[0];
// The verifier reads the chain, Intel PCS and GitHub through undici's global dispatcher.
let v;
try {
  v = new GatewayVerifier({ env, rpcUrl, proxy });
} catch (e) {
  console.error(e.message);
  process.exit(2);
}
if (proxy) setGlobalDispatcher(proxy === 'env' ? new EnvHttpProxyAgent() : new ProxyAgent(proxy));
let r;
try {
  r = await v.ensure(domain);
} catch (e) {
  r = e.result ?? { domain, status: 'attestation_incomplete', error: e.message, steps: [] };
}
if (json) {
  console.log(JSON.stringify(r, (k, val) => (Buffer.isBuffer(val) ? val.toString('hex') : val), 2));
} else {
  console.log(`${domain}  certificate ${r.certSha256 ?? '?'}`);
  (r.steps || []).forEach((s, i) => s && console.log(`  ${STEPS[i]}  ${s.outcome.padEnd(10)} ${s.detail}`));
  if (r.revocation) console.log(`  CA revocation  ${r.revocation.state}: ${r.revocation.detail}`);
  if (r.registryReplaced) console.log(`  registry: ${r.registryReplaced.detail}`);
  if (r.error) console.log(`  error: ${r.error}`);
  for (const [k, label] of [['composeHash', 'compose hash'], ['release', 'release'], ['osImage', 'OS image'], ['appId', 'app id'], ['instanceId', 'instance id']]) {
    if (r[k]) console.log(`  ${label.padEnd(13)} ${r[k]}`);
  }
  console.log(`${r.status.toUpperCase()}`);
}
process.exit(r.status === 'attested' ? 0 : 1);
