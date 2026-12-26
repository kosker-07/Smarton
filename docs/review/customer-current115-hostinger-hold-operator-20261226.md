# Current115 intended Hostinger operator handoff — HOLD

This is a source-only operator profile for the existing intended customer VPS,
not a deployable package, installer command, live configuration or authorization.
It preserves the reviewed current115 source/archive identity and the optimized
eight-slot topology. No Hostinger login, service, DNS, credential or charge is
created by this artifact. Do not use the historical `compose.yaml`,
`preflight.py`, local installer, old product/owner volumes or scratch realm
activation as a substitute.

## Exact artifacts and closed operator

- `customer-current115-hostinger-hold.review.json` records the tested six
  packaged image witnesses, fixed PG16, immutable **historical installer**
  09208ea1 / tree e5c37349 (115 phases, 230 journal records), reviewed source,
  three store/seven private-network slots, protected references and closed gates.
  Local image config IDs from CI 51880727429/160399209596 are **not** published
  OCI digest references. A final reviewed candidate needs its own actual
  repo@sha256 references, image/asset witnesses and approved additive catalog.
- `compose.customer-current115-hostinger-hold.yaml` is a JSON-form Compose
  skeleton. Every service has the same unconditional exit-78 entrypoint, an
  unselected HOLD profile, no public ports, no real env file, no secret
  materialization, and root/data mounts read-only. All named stores and networks
  are external *references*; the profile is not a resource provisioner. Do
  not run `up`, even with the explicit profile. An independently accepted
  production successor is required; toggling a flag is not activation.
- `customer_current115_hostinger_hold_operator.py check-source` validates
  exact repository bytes and closed topology only. Its exit 0 does **not**
  mean readiness. `status` and `activate` always exit 78; there is no host,
  Docker, credential reader, DNS, startup or rollback implementation. The
  disposable test uses only `docker compose config` with fictional references
  and blank local env files; do not render real protected env files into logs.

## Operator decisions still required (in order)

1. Freeze one exact independently accepted current115 release SHA including
   genuine metadata admission, protected key/worker/broker and required GA4
   consent/reviewer/collector services. The eight slots here cover customer
   reader, business DB, two separate native issuer DBs/issuers and two HTTPS
   edges only. The draft-only strategy workflow, worker, broker, key writer,
   GA4, media and public release are **not** enabled or represented by dummy
   services. Use the exact historical archive separately (do not repin the
   changed mixed source or relabel it as new catalog authority).
2. Verify existing authorized VPS/account, actual OS/Compose, capacity,
   current owner workloads and cost; record excluded owner resource IDs.
   Independently review three distinct customer volume identities and seven
   distinct internal-only network identities; no owner DB/service/volume,
   host network, Docker socket or overlay against an unknown existing cluster.
   No new paid resources. Record immutable release images and exact target
   cluster, profile/journal, approved additive-schema decisions. Host remains
   HOLD until actual evidence exists.
3. Operator prepares an absolute root-owned protected directory outside source.
   Review actual TLS SANs and separate CA/client/trust material, per-role
   private file modes, exact inventory and separate native customer/consent
   signing-key custody. The referenced `approved-realms/*` must be
   independently approved **real** native realm artifacts; no synthetic
   fixture realm, scratch bootstrap admin or copied issuer keys. Separate
   least-privilege identity DB initialization and genuine customer/tenant/MFA
   enrollment are prerequisites, not supplied here. The reader's protected
   env reference is intentionally not loaded; future reviewed operator must
   provide its exact private scoped identity, no print or source secret.
4. Review a dedicated least-privilege production startup profile separately.
   Install/verify fresh business catalog via local-peer-only exact archive,
   then approved additive phases and grants; close bootstrap admin and
   unapproved logins. Keep the customer business/issuer stores private.
   Private readiness is not mere liveness: reader `/health` may be 200 while
   `/ready` via trusted customer HTTPS is 503. Require both exact native
   issuer discovery/JWKS and independent authorized real customer session,
   actual GA4 read-only aggregate and authorized GPT draft/receipt under the
   combined owner USD100 server+GPT ceiling (subtract measured infrastructure
   and held/settled/unknown charges). Do not dispatch media or ads.
5. Only a separate approved immutable release, actual readiness, independent
   acceptance and real host rollout/rollback record can authorize public
   HTTPS/DNS cutover. Preserve existing owner routes and email DNS; no port
   publication or DNS modification in this artifact.

## Rollback decision record (required before activation/upgrade)

Record actual old/new release SHA, OCI manifest/image IDs, source/archive,
business cluster/profile/journal and three exact separate store IDs. Stop
new writers and provider egress; retain all holds/UNKNOWN receipts. Take
protected encrypted backups and retention/recovery evidence of all three
stores plus actual independent issuer signing material. Verify exact file
manifests/digests; restore into fresh disjoint isolated volumes/network
with original offline and no egress. Independently prove native signer/JWKS,
request continuity, compatible catalog, scoped roles and readiness. The
controlled backup/restore 215 (51865009031), restart 208 (51862645232) and
optimized issuer 200 (51870465337) proofs are reusable review evidence,
not actual-host encrypted recovery proof. On a failed rollout keep old owner
unchanged, close new public/worker routes, use a separately authorized
compatible restore only after reconciliation. Never down-migrate,
`docker compose down -v`, retry uncertain provider requests or reset roles.
No automatic rollback runs here.
