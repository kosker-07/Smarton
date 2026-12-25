# Isolated host-supervised Compose topology (review candidate)

The six base customer services remain default-off under an explicit reviewed
runtime profile. Three independent offboarding peer profiles admit exactly one reviewed OS UID each with network mode none, no capability or
privilege escalation, root-approved per-actor mount, pinned reviewed source
mount, and dedicated local PostgreSQL socket volume. Reader/key mounts are
separate protected bindings, not shared credentials. Identity database and
business database have distinct named volumes and internal networks; only the
restricted issuer edge intentionally joins both internal networks. No public
ports, automatic restart or deployment are configured.

This is a fixed, review-only Compose specification, **not a production
launcher**. No raw credentials or provider keys are included. Image tags are
review placeholders; a real independently approved host supervisor must pin
actual immutable image IDs, check separate fresh volume IDs and the exact
reviewed phase markers, validate root-owned protected file inventories/PKI,
local socket identities, subnet collision and literal private IPv4, and use
the existing reviewed offline bootstrap/migration/business/vault/admin/
enrollment phases before runtime. Do not set arbitrary env values or start
the runtime profile from this fixture. Never use a shared or wildcard profile to start all offboard actors. A trusted supervisor must invoke the independently approved approver, executor and auditor separately, in that order, using one exact actor profile and single-service one-shot run; actor expiry and database gates remain authoritative. No public TLS or real identity issuer/
customer acceptance is created here. The current protected mounts, local peer
operator, six-service native fixture and current internal strategy/GA4 work have
separate evidence; they cannot by themselves authorize actual deployment.

The isolated CI uses the real Docker Compose effective configuration, fixture
only disabled env input and independent root-owned role directories. A scratch
network-none PostgreSQL instance built from the exact v5 database image
exercises kernel peer authentication using the actual product OS UIDs, with
Compose-run nonroot reader-image probes, each with only its role's approved
mount and socket; cross-role auth must fail. Scratch peer roles are not the
product schema or business authority. This is a mount/readiness and operator
network/UID receipt; no product service startup, customer, providers or
production. The CLI is never run against a live host in this check.

Exact hosted one-actor profile revision: [run 51805067079/job 160156878823](https://github.com/kosker-07/Smarton/actions/runs/51805067079/job/160156878823), source 1f6aa36903cd240150eddeb3b3edf816e0397426, CI 12f82814701043277082323776d535bb1c098a6c, 34/34 unique checks, zero failures. Each operator profile exposes one service only; no shared operator profile. Scratch real PG peer identity check, no actual product startup or authority.
