# Hostinger-intended SMARTon host assembly — review only

This source-only review targets the owner's existing intended 8-vCPU/32-GB
VPS topology; it does not assert that a specific server, DNS name, public TLS
certificate, Docker daemon, storage allocation or access has been verified.
No resource allocation, remote connection, credential or deployment occurs.

## Exact separation and current boundary

- Historic six-service Compose: `compose.customer-host-review.yaml`.
  The old `smarton-host-customer-db-offboard:review` image **cannot** host the
  current 115-phase prospective OpenAI catalog. Do not reuse its database
  volume, the owner service/DB or identity storage.
- New `compose.customer-prospective115-peer-review.yaml`: actual fresh pinned
  PG16 local-peer installer assembly only. Explicit profiles, fresh distinct
  named data and socket volumes, `network_mode: none`, no public port, no
  automatic restart, no valid default operator phase. Existing exact current
  installer requires one approved actor phase/input through stdin; no network
  admin or production runtime. The installer output/terminal guard is review
  evidence, not release-ready.
- The independently reviewed corrected-115 installer is a **separate immutable
  source artifact**, commit `09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e`,
  tree `e5c37349c0cb251977e2feaf560e21ae508090b8`. Current mixed review
  updates GM payload-vault source beyond the inherited installer dependency
  pin; it correctly rejects that mixture. The host peer review archives only
  the exact detached installer tree, checks its commit/tree and cleanliness,
  and does not repin or copy a mixed mutable source directory. The reader
  image is separately built from current reviewed source.
- Exact prospective 19-role reader and OpenAI-only key enrollment are separate
  current images. The old broad enrollment image is not selected for current
  vault split. Reader never mounts vault master, writer role or provider key.
- Existing separate identity DB and customer IdP/edge packages are reviewed;
  the prospective two-realm consent-specific edge remains unimplemented as a
  production route. Never expose Keycloak admin and never attach the owner DB.
- Existing protected broker Compose is a network-none peer/HOLD fixture, not
  runtime egress. The signed A01 positive broker/reviewer source is a protected
  scratch test, not a production transport. No live provider route is selected.

## Host input preflight

`customer_host_protected_mount_review` checks metadata only for four exact base
customer slots (reader key route, OpenAI key enrollment, customer identity
issuer/edge) and two distinct signed scratch broker/reviewer slots. Root uid,
group and exact modes, exact directory entries, regular files, one link,
symlink rejection and stable directory metadata are checked; no secret values
read. It does not validate cert contents, consent, host parent custody or
production role activation, and always denies `--activation`. Other 14-slot
prospective GA4 native mounts remain in their existing separate inventory;
do not substitute this selected base check for their full acceptance.

## Remaining release prerequisites

1. Verify actual intended VPS access and resources, immutable image identities,
   fresh distinct volume IDs, no conflict with the existing owner application
   or owner database, and protected root mount parent ownership.
2. Decide and independently approve the current prospective runtime listener
   wrapper after exact installer terminal journal; the old offboard image
   cannot adopt this volume. The local-peer Compose assembly must remain
   offline. Separate current service certificates/HBA, recovery/backup and
   restart evidence are mandatory.
3. Independently validate integrated current reader/identity/GA4 native
   consent/key gateway/private broker and reviewer runtime in one host-like
   topology, with exact protected credentials and current grants; no public
   broker port, no ambient provider key, no role expansion.
4. Verify real customer authorization, consent and genuine data grants,
   securely enroll scoped provider credentials, confirm actual approved
   funding and combined owner budget, independent real draft acceptance.
5. Verify actual domain ownership and HTTPS from the authorized server route.
   Current owner service/DB and existing DNS remain untouched.

No public DNS, SSH, new resource, customer data, credential use, provider
call, credit/spending or production activation is implied by this review.
