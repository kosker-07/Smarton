# Customer-owned API key delivery authority (provisional 017)
Not deployed. 017 is now stacked on exact #53 canonical 016; actual CI and independent review remain required.

**Provider configuration:** exact server-owned selector local_chatgpt or
customer_api_key. local_chatgpt remains disabled pending verified official
Sign in with ChatGPT eligibility for this commercial project. There is no
alternate development route, token extraction, fallback, or paid dev API.
customer_api_key is enabled only with explicit delivery authorization and
server encryption key version. Dedicated versioned server key loader is
separate from database and customer API credentials. No secret is embedded
in configuration, source, fixture, logging, or response.

**Admin API:** exact authenticated GET /v1/admin/provider-key/status projects only deliveryAuthorized, configured and monthlyCapMinor (no credentials/ref/gen); exact POST /v1/admin/provider-key/rotate with
{"apiKey":"<submitted key>","monthlyCapMinor":null or positive safe integer},
POST .../cap with {"monthlyCapMinor":null or positive safe integer}, and
POST .../revoke with {}. All cap values USD minor units, no implicit default.
Server context derives tenant/subject from fresh verified session; never
accept client tenant/ref/generation or raw bearer. 016 protected bridge must
supply trusted typed digest/generation/session binding after POST CSRF,
origin and exact view-tag checks. DB writer locks exact binding, session
row, explicit admin grant and viewer membership, checks expiry/recovery
before mutation and rechecks before commit. Without this bridge, admin
routes deny. Independent trusted admin issuer/revoker only, no customer
self-grant. Response only {"configured":true|false}; no key, ref, ciphertext,
diagnostics, or identity. A browser form must clear password field at submit
and never persist, cache, log, or display key; no plaintext retrieval route.

**Encryption/rotation:** AES-256-GCM with new random nonce each rotate;
associated data binds tenant, opaque ref, generation and version. DB only
stores authenticated ciphertext, nonce, ref and server key version. Separate key generation and per-mutation revision
CAS and tenant transaction lock prevent concurrent stale rotation/revoke.
Old key ref cannot resolve after rotation; revoke clears current ciphertext
and cap, invalidates ref, increments generation. Backups/WAL retain historical
encrypted copies under retention policy, not active decryptable references.
Atomic sanitized digest-only audit. Master key must be held in a dedicated
secret manager/mount (not this DB, Git or browser); previous key versions
only available as required for controlled recovery, no raw key lookup API.

**Agent delivery:** only matching consumed production permit can fetch its
tenant's ciphertext via fixed role-attempt execute-only function. Decrypt
inside trusted worker using same tenant/ref/generation AAD; never return via
HTTP. 014 pre-send reverify checks live current vault ref and cap; monthly
operating budget period must match current UTC month, canonical cap must
not exceed explicit owner vault cap, and approved per-attempt owner cap
must fit monthly cap. 007 serial atomic holds plus 014 unknown conservative
retention enforce application cap; not a provider-account-wide guarantee.
No auto top-ups, ad spend or publication. Blank/revoked key or cap denies.
Actual customer key and real API test are separate authorized delivery
steps; no real key or paid call here.

Delivery configuration: SMARTON_PROVIDER_MODE=customer_api_key, SMARTON_DELIVERY_AUTHORIZED=1, SMARTON_VAULT_KEY_VERSION=<version>; dedicated web SMARTON_DB_VAULT_WRITER TLS DSN. Root-owned raw 32-byte server encryption key at /run/secrets/smarton-vault-master-<version>, mode 0400 or 0440, no symlink/world/group write. Worker readiness checks metadata only, never decrypts before exact consumed production permit; no credential read in default local mode. A lower positive monthly cap cannot undercut already settled/held obligations.

**Owner instruction:** total combined server+GPT monthly maximum USD100 (10000 USD minor units), editable by separate trusted owner_spend_approver. Model allocation is never automatically USD100; independently measured server charge and its receipt digest must be present, then remaining allocation supports explicit tenant caps only. A globally locked owner-month row serializes all tenant allocation revisions; old held/settled obligations remain allocated even when a key is revoked or cap cleared. Lowering owner cap below commitments locks new paid calls rather than erasing obligations. No provider-account-wide spending guarantee, no fallback, and no real delivery key or API request is provisioned by tests.
