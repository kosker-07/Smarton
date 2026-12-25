# Broker-exclusive canonical admission process (isolated metadata review)

This new default-off review executable gets immutable root plans, authenticated
private peer identity and separate metadata/canonical TLS-only DB mounts. A
private-callback catalog check must pass before request admission. Attestation
and metadata request share one transaction and advisory locks, using a random
broker-only challenge. A fresh canonical transaction binds exact tenant,
worker, request and epoch and calls the existing pinned one-shot validator.
Instead of provider transport it records terminal UNKNOWN metadata. All
unconfirmed transactions terminate; the process does not replay a new request.

The disposable A14 process fixture separately executes the worker with no
password-bearing inherited memory or descriptors, validates both group-readable
DSNs are inaccessible, and seccomp-denies new IP sockets. It checks default
ungranted denial before any request, an isolated temporary test-only canonical
callback grant/actual one-shot metadata record, callback revocation and no replay.
The review executable hard-pins database smarton_w07_service on literal
127.0.0.1:55432 for both mounts and rejects any other destination. There is no
provider, key/decrypt path, transport, real customer, live change or production grant. This fixture does not prove the original product workers have
been migrated off the runtime DB identity. That deployment topology and all-stage
scoped claim/output lifecycle, independent presend and terminal settlement remain
required before any real dispatch; the existing six shared/stage stops stay intact.
