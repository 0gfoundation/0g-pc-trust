// @0gfoundation/pc-gateway-verify — prototype.
//
//   import OpenAI from 'openai';
//   import { createGatewayFetch } from '@0gfoundation/pc-gateway-verify';
//
//   const fetch = createGatewayFetch();                    // { proxy } behind an HTTP proxy
//   const client = new OpenAI({ baseURL: 'https://router-api.0g.ai/v1', apiKey, fetch });
//   // or call fetch(url, init) yourself; fetch.dispatcher is the undici dispatcher
//
// Give a client this fetch, not a dispatcher: a client that does not pass the
// dispatcher on to its fetch sends unchecked, without an error (the OpenAI client v4
// has no fetchOptions, and its default fetch, node-fetch, ignores a dispatcher).
//
// Every connection the client opens is held after the TLS handshake until the
// certificate it presents is attested; otherwise the connection is closed and the
// request fails with GatewayNotAttested. Nothing of the request is sent before. The
// check keeps to the connection's connect timeout (undici's connectTimeout, 10 s by
// default): past it the request fails with GatewayCheckTimeout, and the check goes on,
// so a retry finds its verdict.
// verifiedConnect / verifiedFactory put the same check into a dispatcher of your own.
//
// Layers: attest/ (TDX quotes, DCAP, the registry, X.509: no runtime, nothing
// gateway-specific), dstack/ (the runtime's evidence format; tapp would sit beside
// it), gateway/ (this SDK: the V1–V6 record check, live and archived).

export { GatewayVerifier, GatewayNotAttested, GatewayCheckTimeout, createGatewayDispatcher, createGatewayFetch, verifiedConnect, verifiedFactory } from './gateway/live.js';
export { verifyRecord, STEPS } from './gateway/record.js';
export { verifyArchivedCert } from './gateway/archive.js';
export { MapStore, DirStore } from './gateway/store.js';
export { DOMAIN_ENVIRONMENTS } from './gateway/domains.js';
export { Registry, DEPLOYMENTS } from './attest/registry.js';
export { OS_IMAGES } from './dstack/osimages.js';
