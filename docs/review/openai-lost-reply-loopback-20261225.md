# OpenAI-shaped loopback lost-reply review

This isolated fixture uses the existing legacy W10 canonical PG16 role-attempt
approval, durable dispatch, encrypted fixture vault and finish/usage authority.
It **does not** install the managed A01 broker dispatch overlay, and is not its
acceptance. No real API key, customer content, model calls, or external spend.

The tested wire has only a literal 127.0.0.1 address, exact local certificate
pin, IP-SAN/TLS validation, fixed Responses API path, no SDK or retries, and a
post-TLS/pre-byte authority callback. The opaque correlation header is a
domain-separated SHA-256 of the reviewed request identity. It contains no
tenant, subject, raw credential, raw request identity or source body and
must not be treated as remote idempotency. The exact provider body digest is
verified independently in the loopback server.

Separate controls: (1) full POST receipt followed by connection drop before
any response, (2) full POST followed by HTTP 429 without independently verified
usage, and (3) actual PG authority revocation after TLS but before request
bytes. Both sent-but-unverified outcomes remain UNKNOWN_EXTERNAL with the
actual one dispatch/zero receipt/one attempt, no output or usage, and unchanged
exact reservation, aggregate held and settled values. A fresh spawned process
reopens the same PG ledger and cannot execute the coordinator, consume a new
permit, or re-send the wire. Known local refusal before bytes is distinct
from ambiguous charge; there is still no provider receipt or draft. In any
production adaptation, the independently approved canonical managed broker
must prove identical no-retry and conservative settlement behavior on the
same deployed profile. A support correlation ID is not deduplication.

Extended fixture covers actual SIGKILL after the synthetic TLS receiver has the
whole request but before the sender finished: dispatch committed before bytes,
no false receipt or terminal, exact held cost survives, a fresh process before
lease expiry cannot resend, and independent queue expiry sweep marks UNKNOWN
without a draft. Also exercises a real TLS successful synthetic response, actual
independent production-usage receipt and canonical digest-only REVIEW_PENDING;
no queue-visible draft or settlement, and no second permit. These are still
legacy W10 isolated proofs, not the managed broker or customer panel.
