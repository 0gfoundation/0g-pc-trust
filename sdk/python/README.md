# sdk/python

Local verification SDK for Python. See [`../README.md`](../README.md) for what it
does.

Not implemented yet. The OpenAI Python SDK uses `httpx`, and Python's `ssl` module
has no handshake verification callback, so the check is implemented as a custom
`httpx` transport that inspects the peer certificate before the request is
written.
