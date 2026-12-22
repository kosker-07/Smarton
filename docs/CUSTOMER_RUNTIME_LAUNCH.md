# Actual customer service launch packaging (candidate, not deployment)
The historical presentation Dockerfile remains unchanged. Dockerfile.customer
packages the WSGI service and static TR/EN panel instead of the investor demo.
Dockerfile-specific build context allowlist excludes local secrets, .git, other
workspace files and unrelated artifacts. It contains no migration credentials, no customer data, and no public login
endpoint. Gunicorn runs as a nonroot process with bounded request fields/time.
CI builds an isolated temporary image, runs on loopback with network disabled
and no capabilities, tests /health, /customer and failed /ready without identity,
and verifies missing configuration rejects startup. The image is not published.

Runtime configuration must provide SMARTON_ORIGIN (canonical HTTPS edge),
SMARTON_DATABASE and one restricted SMARTON_DB_<UPPERCASE_ROLE> connection
string per ConnectionFactories field. Each uses a different secret password,
same configured DB host/port, exact role/database, TLS verify-full and vetted
CA path, 2–5 second connect timeout. Implicit PG* settings and unknown libpq
options are denied rather than inherited. Never commit keys/passwords/DSNs.
The launch process does not log or return configuration data. For the current
candidate no identity provider callback is installed: readiness stays false
and no real customer can log in, even if database configuration is valid.
The standalone unconfigured wrapper explicitly denies all protected API reads
and jobs, including existing DB session tokens, instead of treating readiness
failure as sufficient access control.

Before live: merge reviewed composite schema, genuine IdP callback, browser
session and durable nonce integration; provision customer-owned restricted role
credentials via private secrets, validate database TLS and migration/restore,
run dependency inventory/SBOM/vulnerability review and signed image build,
configure a TLS-only trusted reverse proxy (no direct external 8080 access),
then prove authenticated customer access in isolated environment. Existing
Railway/Hostinger accounts, domains, old demo and live data are untouched.

Composite launch supplies exactly eight restricted role factories, including
connector_reader and connector_audit; Docker image only includes the two
necessary connector implementation modules. The 008 challenge service is
available solely as source/test evidence and is not connected to this launch
factory or exposed through HTTP. Valid launch settings do not mean working
customer identity; readiness and protected routes remain deliberately 503.
