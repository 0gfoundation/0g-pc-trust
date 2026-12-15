// node examples/proxy.mjs  (ZG_API_KEY; HTTPS_PROXY and NO_PROXY, or PROXY=http://host:port;
// optionally GATEWAY=router-api-staging.0g.ai, MODEL)
//
// The same call as openai.mjs, from a network that reaches the internet only through
// an HTTP CONNECT proxy. Two kinds of traffic have to go through it:
//
//   1. the gateway itself: the request, and the verifier's own reads of the gateway
//      (its certificate, /evidences/). That is the dispatcher's `proxy` option.
//   2. the chain, Intel PCS and GitHub, which the verifier reads with the global fetch.
//      That is undici's global dispatcher. Leave it out and every check comes out
//      incomplete, so every request is refused.
//
// TLS still runs between this process and the gateway's CVM, inside the tunnel: the
// proxy relays ciphertext, and the certificate checked is the gateway's own. A proxy
// that opens TLS (corporate TLS inspection) shows its own certificate instead, and
// every request is refused before a byte of it is written, even when this machine
// trusts the proxy's CA. Such a network has to exempt the gateway domains from
// inspection. SOCKS proxies are refused: undici routes them past the check.

import OpenAI from 'openai';
import { fetch, setGlobalDispatcher, EnvHttpProxyAgent, ProxyAgent } from 'undici';
import { createGatewayDispatcher } from '../src/index.js';

// 'env': HTTPS_PROXY / HTTP_PROXY / NO_PROXY, read as undici reads them.
const proxy = process.env.PROXY || 'env';
const gateway = process.env.GATEWAY ?? 'router-api.0g.ai';
let dispatcher;
try {
  // 1. The gateway: the request, and the verifier's reads of it. Made first: it
  //    refuses a proxy that would bypass the check (SOCKS) before anything else is set.
  dispatcher = createGatewayDispatcher({ domains: [gateway], proxy });
  // 2. The verifier's other reads.
  setGlobalDispatcher(proxy === 'env' ? new EnvHttpProxyAgent() : new ProxyAgent(proxy));

  const client = new OpenAI({ baseURL: `https://${gateway}/v1`, apiKey: process.env.ZG_API_KEY, fetch, fetchOptions: { dispatcher } });
  const r = await client.chat.completions.create({ model: process.env.MODEL ?? 'glm-5', messages: [{ role: 'user', content: 'Say hi.' }] });
  console.log(r.choices[0].message.content);
} catch (e) {
  // A refused gateway is a connection error whose cause says why (GatewayNotAttested).
  console.error(e.cause?.cause?.message ?? e.cause?.message ?? e.message);
  process.exitCode = 1;
} finally {
  await dispatcher?.close();
}
