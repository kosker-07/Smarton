# Separate current115 native reviewer activation/app/browser fixture — proposal HOLD

The prior reviewer cold source 6499fc05 (15/15, no enabled realm) and native
launch-only source 6355bcba (260, A01 PRESEND, destroyed clone) remain exact.
This is new disposable **synthetic reviewer-decision-only** source. No active
issuer, actual browser login, actual metadata decision, broker epoch, old role
grant, customer data, provider call or production is authorized. The approved
activation/listener/browser pin lists are intentionally empty.

## Protected issuer preparation

Parent native root approval remains exact 8 canonical lines with distinct
purpose `SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1`,
actual current115 scope/cluster/journal/plan/CIDR/request SHA and expiry. The
new independent root-FD reviewer issuer approval has purpose
`SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_IDP_DISPOSABLE_V1` and binds
that exact parent digest, request, separate synthetic identity cluster,
disjoint dedicated DB/UI networks/IPs, approved independent reviewer actor and
realm UUID, exact synthetic realm and distinct DB/issuer/UI CA/cert hashes,
expiry bounded by the parent. Source never creates root approval. Root FDs
must be readonly root:root 0400, single inode/read stable. The in-memory realm
compiler derives ONLY the exact disabled reviewer realm into one synthetic
fixture identity/client, no role/decision claims, MFA pwd+OTP; secrets never
enter source/logs. The independent operator must approve the exact resulting
realm hash, actual private DB cluster/network/IP and TLS material.

The new `customer-metadata-reviewer-fixture-active` package is a **proposal**;
do not build or start it before independent review. It preserves the exact
cold realm as baked disabled default, requires protected known-digest issuer
projection and separate readonly active-realm file mount, exact root-owned
inventory, explicit hosted disposable scope and expiry, no ambient credentials.
It starts the fixed optimized reviewer issuer on private namespace HTTPS443
only with those approved mounts and fixed synthetic DB role/hostname. The
supervisor must attest actual dedicated DB cluster, network aliases/IPs,
issuer/DB/UI certs and private namespace capability independently, with no
ports/DNS/old identity stores. The pure dedicated identity DB bootstrap/HBA
plan is for a new synthetic identity cluster only, no business DB role
changes. The only future business reviewer service role is the separately
reviewed `customer_strategy_metadata_review_service` with actual scoped NEW
RPC allowlist from the shared gate, not provisioned here.

## Dedicated fixture app and browser composition

`current115_metadata_reviewer_fixture_http.py` is the source-only protected
private TLS app boundary. It has no production route or auto-approval and its
listener guard is closed. The local SQLite transaction/session store holds
initial/step-up state and cookies by digest, short-lived server nonce and
PKCE verifier in protected local storage, erases them on terminal state, and
marks exact state consumed before exchange. No HTTP token/code storage,
ambiguous retry, generic endpoint, DNS, proxy or redirect forwarding.
Code exchange is only exact synthetic issuer HTTPS endpoint, pinned private IP,
verified hostname/CA plus exact leaf DER commitment, fixed client and callback.
The only app routes are GET/POST `/review/metadata/decision` and exact
`/review/oidc/callback`; actor/approval/intent/tenant cannot come from browser
form. Protected server binds actual shared reviewed UI/repository and nonce of
the independently approved current root scope; the local shape witness is NOT
scope authority. Actual approved shared ScopeCandidate/registered scope and
source/profile pins must be integrated and independently reviewed before
opening this listener or granting any service RPC.

Browser source `current115_native_metadata_reviewer_browser.py` is closed
until reviewed profile pins. It prepares the separate synthetic native
reviewer login before A01 claim (fresh password/OTP, trusted mapped actor),
awaits actual supervisor current-scope readiness, then reads exact current
intent, clicks the real explicit UI form, observes STEP_UP_REQUIRED (not
decision), authenticates distinct state/nonce/PKCE and fresh OTP, and sees
the real callback result only in the original short lease. Browser merely
reports UI response; root must independently verify the actual durable
metadata decision. For OTP single-use, the driver waits for a fresh counter
only BEFORE supervisor starts the new A01 lease, never renews that lease.
Pinned synthetic private hosts and SPKI, no unapproved browser requests,
no callback/state/nonce/token/password logs. No browser client secret.

## Independent review remains mandatory

Before any actual activation, shared lead must provide exact independently
accepted registered root scope (actual locked full current115 intent and
canonical hold/ref/owner/operator/launch/PRESEND witnesses, exact native
identity policy and review nonce SHA, genuine root operator and expiry) and
actual runtime context match, root-approved reviewer-only scratch profile,
and dedicated actual service role/cert/grants **NEW functions only**. Prepare
fresh issuer/initial reviewer authentication before A01 claim; actual owner
decision and challenge, explicit UI action and separate step-up inside same
fresh original lease. Denial/replay/expiry/foreign identity must fail; shared
durable UI/action/approval is the only decision authority. No legacy broker
binding, enrollment epoch, transport, provider, key read, or next role.
Destroy isolated fixture resources after reviewed terminal proof; original
business/owner stores unchanged. This revision performs only offline tests,
including synthetic protected root scope and actual durable local auth-state
semantics; no active issuer image build or browser run.
