# Private GA4 source / audit / append service launcher

This review candidate supplies an executable **three-process** one-shot
collector separate from the owner/customer application. It has no HTTP
listener or browser/customer route, and defaults disabled. The existing
signed consent operator emits only action/state/token hashes; an independent
root-controlled provisioner must bind these to the reviewed immutable GA4
inventory, subject, credential generation, expiry and three distinct
PostgreSQL TLS peer fingerprints. The metadata is not execution authority:
each actual SQL role function independently verifies current consent, scope,
membership, reviewer, credential generation, peer and sealed payload.

- source UID/GID 1185 (only source DB identity, exact binding and Google
  service-account mount; provider file read lazily after the existing current
  signed-consent SQL fence), audit UID/GID 1186 (only audit DB identity), append
  UID/GID 1187 (only append DB identity). All receive an identical short-lived
  root-owned plan and the shared IPC supplemental GID 1188. Each role mount
  has an exact per-role inventory, root-owned group-read-only files, no
  links or substituted DSN paths; the DB TLS files stay pinned by file
  descriptors. Wrong OS/DB role, peer, mount, grant or plan denies.
- Root-owned IPC directory `/run/smarton-ga4-ipc` mode 0750 root:1188;
  audit and append subdirectories owned by their respective role UID:1188,
  mode 2710. Source has read-only IPC bind mount. Servers listen only on
  fixed Unix sockets, mode 0660, and mutually attest kernel SO_PEERCRED
  UID/GID; unrelated or same supplementary group peers do not qualify.
  PID namespaces stay separate (PID 0 outside namespace is valid).
- Each role preflights its own exact catalog, TLS peer and privileges. Source
  requires both independently authenticated peers before beginning the
  existing exact GA4CoreExecution isolated mode. The bounded typed protocol
  is one plan, one attest, one attempt; no raw SQL, arbitrary paths, raw
  provider payloads or retries. Audit validates the previously source-sealed
  digest and append atomically consumes the audited state. No process mounts
  other roles' secrets. The test-only direct three-DB-role composition
  remains supported for prior isolated review fixtures, not product launch.

Private deployment must use separate nonroot read-only containers with
unique mounts, capability drop/no-new-privileges, independent network
egress restrictions (source fixed read-only Google endpoints + private DB;
audit/append private DB only), no public service/domain. The executable
does not provision any customer, provider grant or secret. Fresh GA4-capable
combined DB review profile is a prerequisite; actual independent metadata
enrollment, consent-specific customer IdP interaction, secret custody and
approved real Google property/stream access are separate required gates.
Hosted fixture uses actual PG16, independently signed fictional OIDC consent,
six DB mTLS peers, and local TLS Google fixtures with no external/provider
customer data. No real production activation is authorized.
