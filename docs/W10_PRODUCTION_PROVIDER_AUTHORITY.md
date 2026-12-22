# W10 explicit production model path (014)
This is code for a real model API path, **not an active deployment**. The
default transport/repository remain disabled, and no production grant,
credential or live paid request is provisioned by migration or tests.

014 keeps fixture grants restricted to the nonexistent fixture model and
requires separate production grant issuer and provider approver. Production
approval binds the exact reviewed role-job authority, model, request digest,
actual serialized payload digest, exact model snapshot (alias drift denied), configuration digest and opaque secret
reference, with DB-clock expiry and an irreversible independent revocation
role. The existing active grant, current membership, lease, recovery barrier
and operating USD reservation must remain valid. A single-use dispatch permit
is committed only after durable PRESEND. If sending or receipt verification is
uncertain there is no automatic retry, even if the network never replied.
Approved payload identity must come from the trusted reviewed input and
exact tokenizer/price ceiling calculation before approval, not from the
caller/model. A positive explicit owner cap, approved input-token ceiling and
integer µUSD-per-million-token rates are mandatory; SQL and transport enforce
ceil((approved input × input rate + maximum output × output rate)/1,000,000)
≤ both reserved operating amount and owner cap. The injected trusted exact
model tokenizer must independently count the exact body within the approved
ceiling. Blank cap, absent price/token policy or missing reverify callback
means NOT_SENT. Actual product approval/price policy configuration is not
bundled. After credential resolution the already-consumed permit rechecks
the same request/body/config and all live DB fences immediately before send,
including queue grant expiry in the effective deadline. The HTTPS call has an
absolute monotonic overall deadline alongside socket timeouts; a watchdog
shuts down established sockets and a blocked DNS/connect cannot send late or
extend the caller's waiting deadline. No automatic grant issuance or subscription-as-API use.

OpenAI Responses HTTPS transport uses the fixed official endpoint, one POST,
no redirects, retry, tools, continuation, or stored conversation. JSON object
mode is requested; exact reviewed schema is validated locally by the W10
coordinator rather than assumed from model output. Evidence is framed as
untrusted data. Credential lookup requires an exact consumed permit and an
opaque reference; no key is stored or printed. See
https://platform.openai.com/docs/api-reference/responses/create and
https://platform.openai.com/docs/guides/structured-outputs.
A versioned reviewed price/usage verifier independently binds metered token
counts and exact response/reply/payload digests into an immutable usage
receipt using its separate database role. The single-use dispatch row immutably
records approved input/output bounds, quote ceiling, owner cap and reserved amount.
Both transport and receipt INSERT guard reject usage above any bound; production
finish revalidates the exact immutable receipt and the bounds. Missing or
out-of-ceiling usage remains UNKNOWN_EXTERNAL with no output and conservative
hold; unverified cost is not recorded as verified telemetry. Production finish accepts output
metadata only if this exact receipt matches the attempt, then still remains
REVIEW_PENDING/BLOCKED, never independently accepted. This is metered usage
evidence, not a verified invoice charge. The 012 settlement guard continues
to block **all** bound holds pending independently trusted final invoice
reconciliation; no transfer or settlement occurs here.

Actual provider credentials, independently reviewed price/token ceiling,
secure private evidence and raw output stores, deployment authorization,
verified final invoice binding and worker composition must be supplied by
trusted server configuration; no fallback to fixture mode. The test harness
exercises the production-shaped grant/permit/receipt path with injected
synthetic network response only.
