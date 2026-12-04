# sdk/node

Local verification SDK for Node.js. See [`../README.md`](../README.md) for what it
does.

Not implemented yet. The OpenAI Node SDK sends requests with `fetch`; the planned
approach is a custom dispatcher whose TLS connect options verify the server's
public key during the handshake. `rejectUnauthorized` stays on, and a custom
`checkServerIdentity` must call Node's default `tls.checkServerIdentity` first:
overriding it otherwise drops the hostname check.
