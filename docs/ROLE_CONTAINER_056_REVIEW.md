# 056 isolated OS process startup and mounted role credentials

Actual PG16/TLS and distinct Docker containers: each producer, planner,
evidence tester and independent reviewer receives only its exact 055
least-role inventory. Each process is non-root 65534, read-only filesystem,
no capabilities, no-new-privileges, bounded PID/memory, and only a read-only
root-owned 0440 secret mount. Docker inspection confirms all these actual
properties and internal-only network linking just the disposable fixture DB.

Twelve positive cases verify the existing real process preflight through
TLS and exact DB role permissions before intentional HOLD (no independent
activation); three real separate bad mounts (extra secret, another
nonprivileged role in the wrong named DSN, wrong CA) deny startup. No
provider calls, holds, claims, canonical adoption, or remote deployment.
Secret inputs are synthetic CI-local only and removed after execution.

This is OS/container **isolation and startup proof**, not execution of
actual role tasks in separate OS processes. The separately accepted 055
fixture supervisor proves actual role workers and reviewers through actual
restricted TLS connections with synthetic callbacks but in one test
process. A subsequent isolated native subprocess/container chain is
needed to prove both together. GM reviewer 051 is not in exact 050 release
manifest, so not included in the 12 positive cases; it is not activated.
