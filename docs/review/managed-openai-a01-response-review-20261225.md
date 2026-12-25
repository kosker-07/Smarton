# Managed OpenAI A01 receipt and accepted role output review

This additive candidate follows the separate canonical broker wire-admission
proposal. A durable MAY_HAVE_SENT marker is not itself a response or receipt.
The private broker observation function requires the original challenge and
exact current committed admission. It records only immutable response,
provider-reply and canonical normalized-output digests plus bounded usage.
No default runtime grant and no provider endpoint or key are introduced.

The existing independent ProductionUsageReviewer and canonical receipt table
are retained. Managed receipt INSERT must match the trusted observation and
exact PRESEND attempt, and fails after UNKNOWN. The exact normalized output
digest is independently verified before canonical REVIEW_PENDING; a worker
cannot use a genuine usage receipt to forge another draft. A direct NOT_SENT
after durable wire admission is forbidden. Unknown remains conservative and
cannot be reopened by later ordinary receipt or promotion; separate explicit
reconciliation, if needed, is outside this review. A finalized positive
response cannot later be relabeled by the metadata-only UNKNOWN function.

The pure response verifier reuses the existing reviewed A01 artifact schema and
canonical normalization, and computes bounded synthetic review telemetry from
approved token rates. This is not an invoice or settlement. The fixture has
separate positive and UNKNOWN PG16 cases and invokes the exact private managed
admission RPC sequence (temporary grants restored). It injects only synthetic
provider-shaped raw response bytes; no wire/provider/customer bytes and no
combined OS-network custody assertion. Root's separate broker-process and
real loopback wire tests remain separate until combined acceptance.

Positive: exact independent receipt, canonical REVIEW_PENDING, private
normalized digest, A01 promotion, independent evidence test and A15 PASS,
then queue acceptance and derived source-only artifact. No publication,
customer-visible GM draft or automatic charge. Negative: no response/receipt
after durable UNKNOWN, no direct NOT_SENT after admission, no receipt before
observation, no wrong digest/cost, no forged normalized result, no promotion.

Independent normalization is additionally durable: the existing usage reviewer
must first commit a private exact confirmation witness matching the broker's
raw response digest, reply digest, normalized output digest and measured/bounded
usage. The ordinary receipt INSERT alone cannot mint a matched receipt, even
after broker observation. The fixture proves wrong normalized digest and
unconfirmed receipt denial, exact one-shot reviewer confirmation, and no late
confirmation after UNKNOWN. The auxiliary confirmation RPC has no default grant;
the ordinary canonical receipt remains the sole usage receipt.
