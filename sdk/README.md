# sdk

Local verification SDKs: small libraries that make an OpenAI-compatible client
refuse to talk to anything but an attested 0G Private Computer gateway.

Not implemented yet. Python and Node come first. In Go, the code behind
`pcverify -gateway` (`client/evidence` in `0g-pc-e2ee`) already verifies evidence
bundles, but it is not a stable library API yet, and it does not check the
registry.

## What an SDK does

1. **Builds the list of attested gateway keys.** It fetches the gateways' TLS
   public keys (or certificates) and, for each one, verifies the evidence: the TDX
   quote, its binding to the key, and that both its OS measurement and its compose
   hash are trusted registry entries at the current reference block. The compose
   hash comes from `mr_config_id`, directly for V1 and, for dstack 0.6 (V3), by
   replaying the RTMR3 event log, so the SDK needs the event log from the
   evidence bundle. The list itself does not need to be trusted; every entry is
   checked.
2. **Checks every connection.** It hooks the HTTP client's connection layer. After
   the TLS handshake, the connection is used only if both hold:
   - the certificate passes normal TLS validation: it chains to a publicly trusted
     certificate authority, is valid for the requested hostname, and is within its
     validity period;
   - the server's public key is in the attested list.

   Otherwise the connection is closed and the request is never sent. The attested
   check is added on top of normal validation and never replaces it: an SDK must
   not turn off the HTTP client's certificate verification to install its own
   check. Connections are pooled, so this costs one check per connection, not per
   request.
3. **Keeps the list fresh**, following certificate renewals and blue/green
   switches.

An SDK only verifies. It does not encrypt, modify or route requests.

## Consistency across languages

All SDKs must accept and reject exactly the same evidence. That needs shared
test vectors, which do not exist yet: `0g-pc-e2ee` first has to specify the
evidence bundle format in `SPEC.md` and publish end-to-end vectors as JSON (see
[the root README](../README.md#relationship-to-0g-pc-e2ee)). Every SDK then runs
those vectors in CI. This is a prerequisite for writing the SDKs.

| Directory | Package |
| --- | --- |
| [`python/`](python/) | Python, wrapping the OpenAI Python SDK's HTTP client |
| [`node/`](node/) | Node.js, wrapping the OpenAI Node SDK's HTTP client |
