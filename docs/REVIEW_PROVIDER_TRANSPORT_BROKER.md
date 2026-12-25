# Review-only provider transport custody

This proposal is a bounded concrete component, **not an installed worker,
provider broker, credential authorization, customer access, or live send**.
It deliberately has no real-provider route. Existing product
`role_attempt_runtime` SQL/ACL, canonical transport and stage/dispatch stops
are unchanged. No credential or live data is provisioned.

## Why a separate process is necessary

The existing `DeepSeekStrategyTransport` (source blob
`704b4cd3eb678a2cad51a1bf93d5d3f4dd230748`) consumes the exact production
dispatch, checks token/cap bounds, resolves a credential, connects TLS, then
reverifies immediately before bytes. Its provider response/usage and one-shot
UNKNOWN rules are appropriate inside a trusted process. A worker currently
holding its SQL identity and mounted decrypt secret can also invoke its resolver
or SQL reverify independently; a Python callback alone does not establish a
production credential/TLS trust boundary.

`TrustedProviderTransportBrokerProposal` accepts only a `TransportRequest`,
not a credential, permit, launch ID, arbitrary hostname, verifier or raw vault
route from the worker. A separate trusted gateway obtains the immutable exact
launch and authenticated worker peer independently; the launch identifies
tenant, subject, worker, job, generation, epoch, owner decision, current source
scope, request hash, payload hash, exact request shape, model/rate/credential
reference and generation/configuration/expiry. Request evidence is tenant/scope
bound. It uses the existing DeepSeek payload, permit, token, response and usage
contracts, and exact combined context/cost caps. The synthetic TLS wire accepts
only literal IPv4 loopback, mandatory host/cert validation and an exact leaf
certificate fingerprint; no redirects, URLs, DNS, remote provider endpoint
or arbitrary wire injection. The broker calls the private gateway's reverify
only after actual checked TLS and immediately before bytes. Any outcome after
an uncertain one-shot commit or possible bytes is UNKNOWN, and a consumed
launch is never re-opened by the gateway. Direct credential echo in returned
content is rejected, including decoded JSON content. This is not a claim of
confidentiality against a malicious provider using covert encodings.

## Required actual integration (not implemented)

1. Independently provision/authenticate a separate, least-privilege broker
   process and a worker-to-broker authenticated channel bound to the exact
   immutable launch/worker; do not deserialize arbitrary worker code or trust
   caller-provided launch/key/configuration/verification callbacks.
2. Deliberately migrate the exact existing role/provider authorization and
   canonical consume/reverify operations to a separate restricted daemon
   identity, pin all current source/owner/worker/launch/grant/hold/key/expiry
   checks, and remove worker direct credential/ciphertext resolution, decrypt
   secret and direct provider egress. The current canonical SQL checks
   `session_user='role_attempt_runtime'`; this proposal does not alter or
   bypass it, so a concrete real gateway is intentionally absent. Preserve the
   existing production dispatch and presend one-shot/unknown semantics.
3. The broker itself needs a durable atomic current-key resolve, exact physical
   provider credential generation mapping, a durable one-shot after authenticated
   TLS gate, and terminal no-retry recovery; all must survive crash/restart and
   eventual restore. It alone may hold narrowly scoped decrypt material and
   egress to the exact reviewed provider endpoint. Worker cannot invoke the
   key adapter or raw SQL/egress. Keep provider and customer activation separate.
4. Implement reviewed IPC authentication, process ownership, network isolation,
   secret lifecycle/no raw logs and independently provisioned exact authority;
   then separately authorize actual provider operation. Do not call this
   literal-loopback component a production adapter. It does not mint spend,
   source/storage consent, provider grants, or independent approval.

## Disposable tests

Tests run an actual self-signed-IP TLS fixture at 127.0.0.1 with synthetic
bearer and fictional source bytes. A separate spawned fixture child generates
its own synthetic key and returns only the narrow reply/test booleans.
This is a test pipe, not production IPC authentication. The injected fixture
gateway shares in-memory consumed-state across broker instances to demonstrate
logical denial and terminal uncertainty; it is **not** a production durable
database authority or crash/restore proof. Actual TLS tests reject revocation,
key rotation, timeout/expiry, incorrect pin, wrong launch/request, replay,
ambiguous consume/reverify/terminal outcome, response error and credential echo.
No real key/customer/provider was involved. No canonical send stop is removed.
