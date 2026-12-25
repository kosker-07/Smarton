# Managed A02 / A13 / A14 exact response review

Separate fixed entrypoints for the existing A02 and A14 role-artifact-v2 and
A13 policy-1 contracts. Exact reviewed skill and envelope pins, primary route,
existing canonical request schema and approved input evidence, exact provider
payload/request/model/configuration, approved token counts and rate ceiling.
A13 preserves its existing plain policy-1 canonical output, not a fabricated
artifact-v2 shape. A01's previously verified code is untouched.

This review-only pure response parser normalizes only a DRAFT through the
existing canonical role-specific validators and preserves exact normalized
bytes, response/reply hashes and bounded integer usage telemetry. It rejects
wrong schema/evidence/classification/model/approval/cost, tool calls or
unreviewed annotations, prior-response state and duplicate JSON fields. No
network, key resolution, provider send, receipt, charge or role activation.

Disposable hosted PG16 tests hook the exact existing managed A02/A13/A14
current scope/request/approval fixtures after the actual target dispatch
denial. The typed permit is **approval-shaped data from the real current
fixture approval/lease**, not a durable consumed production dispatch.
Historical accepted predecessor fixture work remains separate. The test
validates the exact target canonical request and approval row, positive
synthetic reply against existing canonical normalization, and negative
response or permit mutations. The target attempt, hold, aggregate budget,
dispatch and receipt rows remain unchanged. No combined downstream managed
wire/receipt/output acceptance or real provider authorization is inferred.
