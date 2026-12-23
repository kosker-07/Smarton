# SMARTon 079 — split disposable host-port and database proof (review only)

Baseline exact source `f07b9d809688fee23bf1d63d9649d9679bcfb7b2`:
workflow starting blob `7f9dd1493e615a19f218a9436b713a09dd91aacc`;
fixture runner starting blob `496548f521a94b80993f70ad71d9cb34c1abd1f2`.
Both local starting files were checked against those exact remote blobs.

## Evidence and root cause boundary

Hosted run 51409068017 / job 158848108926 reached actual controlled DB
topology verification (+9 negative copies), separate restricted issuer/runtime
approval/apply, independently committed viewer readback, replay/role/receipt
denials and operator verification. Its late host listener inventory reported one
non-standard-loopback row and held **before the fixed port relay started**.
The old diagnostic hardcoded "443" even when the actual filter included both
443 and 8444. Thus the precise occupied port and listener identity were **not**
established by that log; the output is not evidence of an independent
source/TLS/OIDC lifecycle error. No new job was dispatched or retried.

## CI-only correction

- Independent GitHub-hosted jobs at the same exact source, separate disposable
  fixture/DB on each VM, with fail-fast disabled and no continue-on-error:
  `owner-local-079 / db-readback` and
  `owner-local-079 / fixed-lifecycle`. Both are required before claiming
  whole controlled 079 PASS; either failure remains explicit.
- DB-only uses the existing exact image/cluster/topology/marker/role/fixture
  policy/signed approval/apply/readback/operator verification checks, then
  confirms neither customer nor proxy has even a stopped container. It
  produces no host-port, browser, owner login or end-to-end lifecycle verdict.
- Full lifecycle repeats the complete fixture against its own fresh database;
  it requires a strict read-only fixed-port inventory before any fixture
  generation/build/mount/application mutation. The runner also checks before
  its local policy/approval fixture and immediately before relay. Counts for
  each required port identify the correct occupied port without printing
  address or process identity; any listener, warning, malformed inventory,
  command failure or timeout returns HOLD. Legacy non-private 076 still checks
  its original 443-only requirement; private 078/079 checks both 443/8444.
- Existing exact proxy and issuer image/edge/network/readonly/no host binding,
  TLS trust/hostname/mutual role constraints, actual login lifecycle and
  deny probes, fixed relay bind and bounded supervisor cleanup remain
  unchanged. A final inventory must also be successful and empty; errors
  cannot appear as empty success. Inventory is a snapshot, not a reservation;
  races fail closed at existing actual bind/checks. Compound pre-start guards
  separately check both Compose commands and both empty results.
- No production/runtime/wrapper changes, no port reconfiguration,
  arbitrary fallback ports, process termination, network changes, host
  installs or retry logic. Nonstandard/occupied port means a non-green
  lifecycle run, not a skipped test or authorization to change its owner.

## Local evidence and remaining proof

14/14 offline unit tests pass under isolated Python invocation, including
443 and 8444 conflicts independently, existing loopback occupation, strict
sanitized parsing, invalid guards, tool warnings, timeouts and exact read-only
subprocess argv. Test runner bash syntax, workflow YAML/matrix/conditional
checks and all eleven workflow shell blocks pass the local syntax check.
No actual hosted DB, Docker, real fixed-port bind, real owner PC, actual owner
login, provider call, spend, or canonical migration was executed for this
candidate. Actual new-source hosted two-job result is still pending. It is
not a replacement for actual independently approved physical owner topology
and real sign-in proof, and the previous partial evidence remains separate.
