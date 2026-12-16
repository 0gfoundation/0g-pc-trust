# sdk

Local verification SDKs: small libraries that make an OpenAI-compatible client
refuse to talk to anything but an attested 0G Private Computer gateway.

Node and Python have prototypes ([`node/`](node/), [`python/`](python/)). In Go, the code
behind `pcverify -gateway` (`client/evidence` in `0g-pc-e2ee`) verifies the same
evidence, but it is not a stable library API yet.

## What an SDK does

1. **Verifies each certificate a gateway presents.** It fetches the evidence
   bundle the gateway serves and verifies it: the TDX quote, its binding to the
   certificate, and that both its OS measurement and its compose hash are trusted
   registry entries for a certificate issued when this one was. The compose hash
   comes from `mr_config_id`, directly for V1 and, for dstack 0.6 (V3), by
   replaying the RTMR3 event log, so the SDK needs the event log from the evidence
   bundle. Where the evidence comes from does not need to be trusted; all of it is
   checked.
2. **Checks every connection.** It hooks the HTTP client's connection layer. After
   the TLS handshake, the connection is used only if both hold:
   - the certificate passes normal TLS validation: it chains to a publicly trusted
     certificate authority, is valid for the requested hostname, and is within its
     validity period;
   - the certificate is one whose evidence verified.

   Otherwise the connection is closed and the request is never sent. The attested
   check is added on top of normal validation and never replaces it: an SDK must
   not turn off the HTTP client's certificate verification to install its own
   check. Connections are pooled, so this costs one check per connection, not per
   request.
3. **Remembers verdicts briefly** (a passing one per certificate, for minutes and
   never past its expiry), so certificate renewals and blue/green switches are
   verified as they appear.

An SDK only verifies. It does not encrypt, modify or route requests.

## Consistency across languages

All SDKs must accept and reject exactly the same evidence. `0g-pc-e2ee`
specifies it in `protocol/GATEWAY-EVIDENCE.md` and publishes end-to-end vectors in
`protocol/testdata/gateway-evidence`; every SDK runs them in CI, at the commit
[`web.yml`](../.github/workflows/web.yml) pins as `PCVERIFY_REF`, the same
`pcverify` the website runs.

| Directory | Package |
| --- | --- |
| [`python/`](python/) | Python, wrapping the OpenAI Python SDK's HTTP client (httpx2 or httpx; prototype) |
| [`node/`](node/) | Node.js, wrapping the OpenAI Node SDK's HTTP client (prototype) |
