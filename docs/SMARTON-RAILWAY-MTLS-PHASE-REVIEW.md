# SMARTon isolated PostgreSQL mTLS candidate
Review-only files on exact abec870ade559246722a8abbf3e77cdc404e8212. No canonical or live mutation. No provider calls.

Stage the four files under deploy/smarton in the exact source checkout and root app mTLS proposal separately. Build on a dedicated Linux FRESH Docker runner (Docker unavailable in author environment). Build context must be the reviewed checkout, not /workspace/shared or a secret-bearing directory:

```sh
docker build -f deploy/smarton/Dockerfile.railway-postgres-mtls -t smarton-mtls-db-test .
docker build -f deploy/smarton/Dockerfile.railway-mtls-operator -t smarton-mtls-operator-test .
docker build -f Dockerfile.railway-mtls-closed-db -t smarton-mtls-app-test .
docker build -f deploy/smarton/Dockerfile.railway-pg-deny -t smarton-prior-deny-test .
docker pull postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
SMARTON_RAILWAY_CONTAINER_FIXTURE=yes GITHUB_ACTIONS=true python3 tests/deploy/railway_mtls_phase_ci.py . smarton-mtls-db-test smarton-mtls-operator-test smarton-mtls-app-test smarton-prior-deny-test
```

Actual test attempts guarded fresh bootstrap on one Docker volume and exact prior deny-only initialization with lost+found on another, rejects unapproved adoption, then explicitly adopts that second local volume, runs canonical bootstrap operator, switches same volume to migrate and runs canonical migration operator, then runtime and closed app using eight certs and passwords. Distinct client IPs, wrong CA/CRL/cert/password/role/cleartext/no cert, forbidden raw HBA input, phase downgrade and restart of persistent same volume tested. Identity-runtime is separate future phase; no real owner login or provider invocation. /health is only liveness; /ready must remain 503. Neither a pass nor live Railway activation is claimed here. Do not upload temporary files, Docker inspect environment, logs, tokens or credentials.

Actual Railway production guard: no TCP or HTTP DB domain, separate workspace and same private project/environment, separate trusted CA issuers, exact server SAN, role certificates signed by client CA only, separate CRL with current validity, eight closed runtime roles. Broad private CIDRs are transport classes only, not authentication: CN+SCRAM mandatory in every HBA hostssl row. The persistent root-owned marker prevents backwards phase changes. A pre-existing legacy deny-only volume can only be deliberately adopted in bootstrap with SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY=1 after a separate independent review of the exact empty database; canonical bootstrap verifies role absence, not every arbitrary catalog object. Never adopt an unknown volume. No rollback switch. Failed phase deployment must be retried at that phase or recovered under explicitly reviewed backup/restore procedure.

For existing Railway services retaining undeletable variable names, the three known deny-only/HBA variables may remain only as the exact literal `RETIRED_BY_MTLS_V1` together (all three or none); the adapter never parses these retired values as HBA. The admin password name after bootstrap can be absent or this exact literal only. This does not delete or expose historical credentials. The next phases must set adoption to 0 and must not retain any admin-password file. A fresh container is required for every phase transition.
