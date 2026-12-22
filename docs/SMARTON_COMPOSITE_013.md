# Integrated 013 budget read/customer UI candidate — not production

Exact #51 f9b676d620c81f9c2a52e08de078b021e8b20474 (canonical 012,
same tree as b0b5ff19053a666201b72bfd63ba0878e72e8e2b) and its #48 backup
fixes, exact #49 e06cac076b85f55c04e1b9c4802d207090cb205d, exact #50
2db76d2d4ccf233cb9341e4abd973215c4f2af7e are ancestors. Local budget
HTTP 0b19f14277fbc15d61b2f75dcdbd5e267d4e04f2 and UI
c1d9261edf94a12e1da69f7aee39ad518ee4f7a1 are merged. Conflict resolution
preserves recovery-shared-lock queue aggregate, incremental historical
migration checks 009→010→011→012→013, accepted #50 budget fixture,
and existing backup evidence/controls. Capacity now provisions 013 roles
and labels canonical 013; thresholds unchanged.

All /v1/budgets/ paths, including malformed ones, are protected by cookie
bridge; bearer injection refused, exact cookie view-tag required on reads,
GET only, no query. Actual isolated PostgreSQL/localhost HTTPS harness
now grants one fixture-only scoped budget, reads real seeded ledger via
actual customer HTTP composition, verifies response tag/amounts, missing
and wrong tags, malformed prefix raw-bearer bypass and scope denial.
Existing Chromium UI fixture remains synthetic and independently requires
exact hosted CI. Dockerfile.customer and its strict ignore allow only the
two newly imported budget Python modules; Docker CI watches those paths.
No change to legacy presentation image.

Actual #50 component PG36 and prior matrix are historical evidence, not
integrated acceptance. Exact-head CI required for PostgreSQL, browser,
Docker, backup/restore and capacity. No real permission, IdP, provider,
customer data, production deployment, billing or activation.
