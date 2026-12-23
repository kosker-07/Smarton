# SMARTon production deployment package (VPS)
This is the actual customer runtime container and isolated PostgreSQL, not
the old Railway demo. It intentionally cannot serve a customer until genuine
identity composition gives /ready HTTP 200. Do not deploy while corresponding
release gates fail.

## Operator prerequisites (outside the public repository)
- Dedicated host/Compose v2, immutable approved SMARTon commit and image
  review, firewall permitting only required HTTPS, no public DB ports.
- An absolute external secret directory, not in a Git checkout. Keep
  DB/role credentials distinct, random >=32 printable ASCII characters. Supply
  db-admin-password, db-server-cert, db-server-key, smarton-db-ca.pem and
  web-cert/web-key (real cert for smarton.4you-tech.com). The DB certificate
  must validate the DNS SAN smarton-db. No passwords in compose interpolation.
- bootstrap/ contains one file per exact role in roles.py (owner+canonical);
  migrate/ only snapshot_owner; customer/ only the ten RUNTIME role files including oidc_challenge_runtime and browser_session_runtime, same
  credentials for matching roles. Ensure local Compose bind-mounted secret
  permissions: UID 65534 must read only its intended files; no broad
  group/world access to secret directories. DB and proxy private keys are
  root-readable in their respective containers. Mount the deployment on
  a dedicated host. Do not seed fixture grants or customers.
- A reviewed immutable nginx image pin SMARTON_PROXY_IMAGE (repo@sha256:...),
  reviewed upstream version and security scan; no unpinned default.
  SMARTON_SECRET_DIR points to the private directory.
- Set SMARTON_OIDC_ENABLE=1 for approved genuine identity operation; explicit 0
  only for the closed validation (ready503); no default. identity/ contains
  exactly the four files below and is readable only by authorized operator
  and container UID 65534. These are mounted individually in customer only:
  smarton-oidc-policy.json, smarton-oidc-client-secret,
  smarton-oidc-cookie-key (32 raw bytes AES), smarton-session-view-key (32 raw
  distinct bytes HMAC). The policy must contain exact vetted HTTPS
  issuer/authorization_endpoint/token_endpoint/jwks_endpoint, client_id,
  provider_ref, keys (kid -> PEM RSA public key), bindings (external-sub ->
  tenant/subject), and mfa_acr supported by the approved IdP. Register
  https://smarton.4you-tech.com/oidc/callback as exact redirect URI and
  client_secret_post + S256 PKCE. Provision independently authorized existing
  customer membership/grants via trusted operator flow; never trust a
  request-supplied tenant. Do not store provider secret values or private
  user bindings in source. The local readiness check alone does not prove
  external authentication; verify an actual approved account before live.
- Approved hosting and cost boundary: use the existing authorized instance
  only; no new paid project, external call or ad spend. Model provider and
  real worker activation remain separate, disabled until accepted and
  owner-approved operating cap. An empty cap is no permission to spend.
- Check both private subnets are unused on the host. DNS and valid TLS are
  separate owner-authorized actions; no domain mutation here.
- PostgreSQL 16 volume backup encryption, retention, private access and
  tested strict isolated restore/reconciliation before upgrading customers.
  Never use docker compose down -v or erase migration history.

## Activation order
Run from this repository's deploy/smarton directory on the actual isolated
host. First explicitly approve the target and record release SHA, stop any
writer, take protected backup if existing, and verify isolated restore.
```
sudo --preserve-env=SMARTON_SECRET_DIR,SMARTON_PROXY_IMAGE,SMARTON_BIND_ADDRESS,SMARTON_OIDC_ENABLE python3 preflight.py
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml up -d smarton-db
docker compose -f compose.yaml --profile bootstrap run --rm bootstrap
docker compose -f compose.yaml run --rm migrate
docker compose -f compose.yaml up -d customer
```
Bootstrap is ONLY for a fresh dedicated cluster; refuses existing roles;
run once. Existing databases must follow reviewed migrations/imports;
never rerun bootstrap to reset identities. Migration calls the repository's
canonical pinned 002–018 migration authority, not ad hoc SQL. Canonical
014/015 role identities are bootstrapped but never granted customer-runtime
credentials or an operating/provider grant. Browser generation 016 provides
the actual opaque binding fence, with no callback session-cookie race.

The customer image is the real WSGI runtime. DB uses verify-full TLS.
Migration/admin passwords never mounted in customer. Customer /ready must
be 200 via private healthcheck after real identity composition and database
authorization; until then proxy is not started by Compose. After exact
independent readiness including real customer login and no cross-tenant
access, authorized operator may enable the release profile. Default binding
is localhost; public bind explicitly requires approved SMARTON_BIND_ADDRESS.
```
docker compose -f compose.yaml --profile release up -d proxy
```
Check certificate hostname and expiry, panel TR/EN, login/logout, DB
authorization, and independently verify actual service, not static HTML.
Do not open real agent spending or advertising merely because web is live.
The worker, customer identity configuration and provider release package
are separate implementation work; do not substitute a dummy worker.

## Rollback
Stop proxy/customer/worker writers; retain database volume. Never perform
automatic down migration. Use prior app only with demonstrably compatible
canonical schema, or restore reviewed encrypted backup into separate cluster
then use established quarantine/reconciliation gate before allowed reopening.
Verify exact data and effective privileges and retain unknown charges.

## Development on the owner's own PC only (Windows WSL2 or Linux)
No cloud deployment or public port. Use a separate local private secret
directory and database volume (Compose project smarton-local), genuine
TLS certificate trusted by the owner's browser, SAN smarton.localhost,
and register exact redirect https://smarton.localhost/oidc/callback with the
actual approved IdP. Do not map the production hostname or reuse production
customer credentials. The local DB TLS certificate still uses smarton-db.
Do not install or bypass browser trust automatically; verify certificate
using the OS trust store according to operator policy. No demo seed.
Use Docker Desktop WSL2 integration (or a local Docker daemon with
Compose >=2.24.4 for the !override port declaration); reserve port 443.
The local override enforces the literal IPv4 loopback bind, independent of
caller environment. No externally visible host network or external agent
provider calls. No SIWC credential or alternative GPT token is included.

For a completely new local secret directory, the optional owner-PC-only
helper creates fresh DB credentials and certificates without overwriting or
printing secrets. Run `sudo python3 deploy/smarton/local-prepare.py /absolute/private/new-directory`.
It intentionally leaves identity/ empty. A real verified IdP still must be
configured by the operator, using the exact four secret files, ownership
65534 and mode 0400. Do not feed those files to the assistant or source.
Trust the generated local CA only on the intended development PC after
inspection; it must never be reused for production. Protect its private key.
Appropriate operator-approved provider registration is a prerequisite,
not an instruction to create unauthorized paid services.

Once the external private files in this document are prepared locally:
```sh
# The shell must have access to operator-owned files without printing them.
# Set SMARTON_SECRET_DIR and approved SMARTON_PROXY_IMAGE in your shell.
sh deploy/smarton/local-install.sh init
```
For subsequent starts: `sh deploy/smarton/local-install.sh start`.
Never use init to reset an existing volume. Confirm browser resolves
smarton.localhost to 127.0.0.1 and opens verified HTTPS, then log in with
an actual authorized identity. Confirm `docker compose -p smarton-local
-f deploy/smarton/compose.yaml -f deploy/smarton/compose.local.yaml ps`
shows only localhost:443 published and private DB with no published ports.
Do not assert actual model operation; DEV GPT is HOLD until SMARTon official
SIWC eligibility is verified; delivery API keys must use the reviewed
customer-owned vault and remain absent here.

The cloud development environment does not have access to the owner's PC;
packaging and local validation here are not proof of installation there.
OAuth callback query strings may contain a one-use code: access logs are
disabled, nginx request-bearing error diagnostics are discarded; private
health and process status are used instead. Do not enable request logging
without audited redaction of query, headers and cookies.

## Explicit delivery-only encrypted key and worker profile
No delivery profile is started by the local installer. In production only,
owner separately enables the actual customer-vault mode after acceptance:
SMARTON_PROVIDER_MODE=customer_api_key, SMARTON_DELIVERY_AUTHORIZED=1,
SMARTON_VAULT_KEY_VERSION (exact approved key version), actual OIDC enabled.
Use compose.yaml plus compose.delivery.yaml, never the local override. Only a separately approved actual worker uses the additional compose.delivery-worker.yaml overlay.
The web receives only its separate vault-writer password (same role password
as bootstrap, different from all other roles) and root-owned read-only
32-byte vault-master-<version> file (0440, group 65534). The same exact
master key is mounted to the authorized worker. No API key is read via
environment, config file, source or worker secret mount. Customer key is
submitted through independently granted protected vault UI.

Worker explicitly requires delivery-worker profile, the fixed approved
tenant/subject/actor plan, distinct TLS DSNs, approved evidence, actual
positive owner allocation with measured server charge, and protected
private-drafts volume. The existing editable combined owner cap defaults
to USD100 (in minor units) for infrastructure and model expenditure; this
is a maximum, not authorization or proof of usage. Empty model allocation,
missing confirmed infrastructure charge/receipt, or unknown usage blocks
dispatch. No fallback to development ChatGPT, no automatic paid call,
ad spend or publishing. Worker does not start merely because web is live.
Prepare delivery/worker directory root-owned 0550 group 65534; exact DSN, plan and
evidence files root-owned 0440 and group-readable by 65534. Set the three distinct SMARTON_WORKER_EVIDENCE_ONE/TWO/THREE IDs to the exact approved plan IDs; only individually named secrets are mounted, never the entire directory. No API secret
or plaintext key in that directory. Customer and worker mount the master
only from the same external versioned file; no local profile mounts it.

## Explicit GA4 read-only consent overlay
The base and local installer set SMARTON_GA4_ENABLE=0 and mount no GA4 keys.
Separately authorize the exact read-only GA4 account and property, enable
SMARTON_GA4_ENABLE=1 and SMARTON_GA4_READONLY_AUTHORIZED=1, and provide
ga4/ as an external root-owned 0550 directory group 65534 with precisely
smarton-ga4-binding.json, smarton-ga4-observation-dsn,
smarton-ga4-service-account.json (root-owned 0440 group 65534).
The observation writer DSN must use the same private database and exact
restricted role with distinct password and TLS verify-full. No provider
credential or GA4 service account may appear in the worker; it receives
only smarton-ga4-strategy-reader-dsn to read the committed scoped receipt.
Run the preflight with the explicit GA4 authorization variables preserved,
then use the separate compose.ga4-readonly.yaml overlay after the base or
approved local override. This optional profile reads only approved GA4
aggregate metrics, no write, ads publication or spend. An unconfigured
or unapproved account remains unavailable; no fixture fallback.
