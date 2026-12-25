# OpenAI managed configuration metadata (25 Dec 2026, review-only)

Independent offline metadata binding for the actual existing managed customer run,
current OpenAI vault generation and owner-approved OpenAI descriptor. A separate
least-privilege PostgreSQL login has one boolean read-only review RPC. Registry
contains only versioned canonical configuration bytes plus reviewed tokenizer and
price digests, no key material; the enrolled reviewer is distinct from customer,
owner and operator. The offline scope pins the exact job/stage, config/source
commitments, approved maxima and cap. Config and binding are append-only, config
revocation is separate. The RPC checks the owned current run/limit/membership and
exact source *commitment*, active vault reference/generation, context and cost
bounds, and current config revocation/expiry. It does not certify source content,
actual prices/tokenization or sufficient owner allocation and HELD reservation;
these remain present in the later pure checker and canonical runtime separately.
It never grants, admits, consumes, issues a permit, resolves key, sends, charges,
or creates attempt/hold rows. Result is transient metadata, not a lock or
authority to send. Existing DeepSeek runtime and transport deny files unchanged.

Fixture reuses the actual existing PG16 customer request/START, owner window and
manifest approval, plus the real encrypted synthetic OpenAI vault fixture.
It exits before any role worker or provider request; actual customer data false.
Source and approval role are fixture-only. No canonical adoption or production
deployment. Rollback is allowed only while the added registry is empty and
requires full evidence visibility; otherwise refuses and preserves evidence.
