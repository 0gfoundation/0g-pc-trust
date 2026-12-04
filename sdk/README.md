# sdk

Local verification SDKs: small libraries that make an OpenAI-compatible client
refuse to talk to anything but an attested 0G Private Computer gateway.

Not implemented yet. Python and Node come first; Go users can build on
`github.com/0gfoundation/0g-pc-e2ee/protocol` and `pcverify` directly.

## What an SDK does

1. **Builds the list of attested gateway keys.** It fetches the gateways' TLS
   public keys (or certificates) and, for each one, verifies the evidence: TDX
   quote → binding to the key → compose hash → valid registry entry. The list
   itself does not need to be trusted; every entry is checked.
2. **Checks every connection.** It hooks the HTTP client's connection layer: after
   the TLS handshake, if the server's public key is not in the list, the
   connection is closed and the request is never sent. Connections are pooled, so
   this costs one check per connection, not per request.
3. **Keeps the list fresh**, following certificate renewals and blue/green
   switches.

An SDK only verifies. It does not encrypt, modify or route requests.

## Consistency across languages

Every SDK runs the known-answer test vectors published in `0g-pc-e2ee` in CI, so
all languages accept and reject exactly the same evidence.

| Directory | Package |
| --- | --- |
| [`python/`](python/) | Python, wrapping the OpenAI Python SDK's HTTP client |
| [`node/`](node/) | Node.js, wrapping the OpenAI Node SDK's HTTP client |
