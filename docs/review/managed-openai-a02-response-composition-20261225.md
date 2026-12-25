# Managed OpenAI A02 response/receipt composition — review only

This separate proposed schema profile extends the existing reviewed A01-only
response fence with a fixed A02 route. It requires the exact stage metadata and
stage wire profile; the original A01 proposal, singleton rows, observer and
wire catalog fingerprint remain unchanged. No new production, provider
credential, invoice settlement, ads, or execution authorization is enabled.

The A02 observer accepts only a committed MAY_HAVE_SENT admission, current
exact challenge/request/payload/configuration and canonical dispatch, bounded
approval tokens and integer conservative cost. Its durable metadata witness
contains digests only. The independent receipt reviewer reconstructs the
existing exact role-artifact-v2 policy and checks the raw response separately.
A matching independent confirmation is committed in a distinct transaction
from the canonical usage receipt; the receipt trigger rejects absent,
mismatched, same-transaction or terminal-UNKNOWN confirmations. An admitted
attempt cannot be converted to NOT_SENT or positive REVIEW_PENDING except the
exact reviewed receipt/raw/normalized digest, measured usage and current A02
authority. UNKNOWN is durable and never authorizes a false draft or charge.

The default profile grants neither the observer nor receipt confirmation.
The proposed composed nonroot reviewer allows exactly the two fixed A01 and
A02 confirmation functions plus existing receipt INSERT; no raw DB evidence,
credential reference, vault, broker connection, worker files or challenge.
Only the approved typed aggregate, owner policy and accepted A01 derived
evidence is allowed in its protected plan FD for A02 verification.

Actual PG16 composition catalog probe: source 52cfbbd57f7f84aa19fa06148c2b6f06a81f623d,
CI 83c35f9bf9d91df9504209b74db7189c35266e4a, run 51819796401 job
160203833317: 354/354 unique checks, no external provider, one previous A01
synthetic TLS wire only. The new stage metadata and response fingerprints
were measured and the diagnostic DDL rolled back. This is not yet an A02
canonical dispatch or actual positive response proof. The staged positive and
UNKNOWN continuation requires the final exact grant-aware canonical stage wire routing
profile and separate actual CI; no provider activation is proposed.

## Fresh canonical continuation
The positive and ambiguous scenarios use the already committed actual stage
canonical dispatch and MAY_HAVE_SENT admission in a fresh disposable PG16
fixture. The response bytes are synthetic; no A02 network. Negative worker
finish probes execute the actual canonical entrypoint in a transaction with
rollback so a conservative generic UNKNOWN conversion cannot contaminate the
separate positive scenario. UNKNOWN terminal proof is committed in its own
case, preserving the reservation money while outbox status becomes
UNKNOWN_EXTERNAL. The positive scenario must end exactly REVIEW_PENDING.
