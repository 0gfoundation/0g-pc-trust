# monitor

Watches the public endpoint and its certificates, and publishes what it sees.
Open source, so that anyone can run an independent copy.

Not implemented yet.

## Certificate Transparency monitor

Follows Certificate Transparency in near real time for every certificate valid
for the gateway domain, including wildcard certificates that cover it. A
certificate without a matching evidence bundle raises an alert and is listed
publicly. Aggregators such as crt.sh can lag by days, so the monitor reads from a
real-time source.

## Endpoint prober (optional)

Periodically resolves the domain and performs a TLS handshake from several regions
and networks, recording the resolved address and the certificate actually served.
A certificate that is not from an evidence bundle, or a resolution away from the
expected gateway, raises an alert. Third-party measurement networks (for example
Globalping or RIPE Atlas) can supplement our own probes.

Probes only show what a probe saw at that moment; they complement Certificate
Transparency, they do not replace it.

## Publishing results

Results are appended to a public log. Periodically anchoring a hash of the log on
chain makes later edits detectable.
