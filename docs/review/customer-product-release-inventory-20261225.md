# Customer base product release inventory (review only)

The prior `deploy/smarton/railway-customer-deployment.review.json` is a single
reader-service setting. It is not a complete product deployment: the customer
reader, dedicated application PostgreSQL, separate key-enrollment server, native
customer IdP, native IdP PostgreSQL, and customer IdP edge are six distinct
surfaces. None may borrow the existing owner service, credentials or volume.

This additive candidate supplies the exact **six base service** proposed
inventory at source review
`5049c4d865c4b1f3e9796d9252825794447ff42c`, based on the separately exercised
v4 vault product and IdP database. It does **not** describe the later offboarding
profile or the yet-unintegrated strategy/GA4 worker services, does not replace
the old service settings, and is not an importable Railway deployment file.

## Offline evidence

From an exact checkout containing the source-pinned review and these four
additive files:

```sh
python -m deploy.smarton.customer_product_release_review \
  --source-root . --manifest deploy/smarton/customer-product-services.review.json
python -m unittest discover -s tests/deploy -p test_customer_product_release_review.py -v
```

A successful command reports **reviewValid=true** for 30 critical Git source
blob pins and six candidate services. It always reports
`activationAuthorized=false`, `runtimeEvidenceVerified=false` and
`productionReady=false`. The deliberately nondeploying `--activation` option
exits HOLD 78 even on a valid candidate. The checker only reads the reviewed
source and proposed metadata, never live environment values or secret files.
Actual locally run tests against exact individually fetched GitHub blob files:
20/20, with negative controls for duplicate keys, public private-service
ingress, owner/volume reuse, missing/extra services, role escalation, incorrect
domains, unexpected runtime configuration, missing/mutable mounts, bootstrap
secret retention, source change/symlink, and false approval/readiness.
This is offline static validation, no provider call or hosted runtime result.

## Release blockers proven by the existing source

- The reader's separate key gateway in
  `internal/runtime/customer_key_gateway.py` requires
  `/run/smarton-key-gateway` with an independently installed root-owned read-only
  four-file inventory; the reader never receives vault-writer credentials.
  The actual v4 test used 0:65534 0750 directory / 0440 files, read-only container,
  dropped capabilities, no-new-privileges and private ephemeral secret directory.
- The key enrollment image enters `internal.runtime.customer_key_enrollment`
  directly. Its exact code accepts only the enable gate and ten protected
  files under `/run/secrets/smarton-key-enrollment`, not generic environment
  provider keys or secret-source conversion. It requires actual private literal
  IPv4 and an independent mTLS peer pin. A model key arriving in email is not
  proof of this secure managed-service mount capability. A production setup
  must prove those mount and network properties rather than bypass them.
- `Scope.from_bytes` in the key runtime binds **one approved tenant and
  subject** to the process. Do not claim generic multi-tenant key enrollment
  across arbitrary customers. A tenant-specific deployment/routing design or
  a separately reviewed multi-tenant service and isolation acceptance must
  precede broader rollout.
- v4 PostgreSQL has seven controlled phases; local peer DB operations need
  an independently approved same-host/private socket execution route. Never
  replace that with a remote password/superuser. Identity DB bootstrap/runtime
  uses a distinct fresh volume, separate owner-free SCRAM and verified server
  TLS; identity DB does not use client mTLS and may not share the app DB.
- The native IdP and restricted public IdP edge have explicit supported
  `railway-env` secret-source entrypoints. The proposed inventory requests
  this mode, but a separate successful native DB/IdP fixture does not prove
  that exact managed Railway mode or six-service startup. The approved scope
  hashes and secret variables are metadata names only, no values are supplied.
- Only the branded customer reader and identity edge may request public domains
  `smarton.4you-tech.com` and `identity.smarton.4you-tech.com`; the planned
  internal ports remain private. Do not move the owner domain or configure
  DNS/SSL before distinct authorized service ownership and HTTPS acceptance.
  `/health` remains liveness; it cannot certify a customer login, real provider
  or actual business data.

The v4 fixture verified 19 reader/database roles plus one independent vault
writer on real local containers; the reader actually configured a reviewed
14-role subset. The exact plan preserves that subset and keeps execution off.
The separate identity DB/IdP evidence does not automatically qualify the
combined six services. Actual managed service IDs, fresh volume IDs, PKI and
secure mounts, private topology, release and real approved customer/provider/
GA4 evidence remain HOLD. No canonical changes, live data, deploy or spend
are authorized by this document or checker.
