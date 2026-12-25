# Managed stage worker broker custody v2 (review)

Scoped post-lease A01/A02/A13/A14 clean-exec workers use only a fixed Unix
SEQPACKET current/claim/UNKNOWN-terminal session. Broker holds the original
role_attempt_runtime login, exact root immutable stage/job/authority/request
plan and private TLS DB connection. Worker receives no DB credential, SQL
adapter, provider permit, key resolver or unrestricted audit/output RPC.
The shared public current seam is tightened by private exact-stage runtime
validators with deterministic manifest and mapping lookup, a stricter stage
selector, exact running request derived from immutable approved DB plan (and
compared to the broker root request pin), no new ACL grants, and automatic refusal of an unprepared managed
stage. Previous A14-only current RPC pin deliberately changes; the old and
unified variants must not be started together. Scope is literal disposable
localhost:55432/smarton_w07_service. No original provider dispatch/PRESEND
stops are touched.

Existing product PRECLAIM and queue claim are independently completed in
each disposable fixture; the review RPC is only the subsequent attempt
current/durable claim/conservative UNKNOWN terminal. A future product
activation must move preclaim, queue claim, current, exact audited presend
and output/usage/terminal operations into appropriately isolated broker
authority, remove the direct runtime login from managed workers' mounts,
and enforce DB HBA/identity and provider egress topology. GM managed current
authority remains explicitly held: gm_bound_sources_current exists but
managed owner/manifest/source/credential locks must also be composed in
the canonical worker scope; generic GM metadata is not sufficient. The
review deliberately refuses managed OpenAI until exact reviewed provider
stage authority is present. No production, real customer, key handling,
provider or live authorization.
