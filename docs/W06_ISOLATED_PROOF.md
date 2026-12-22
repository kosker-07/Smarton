# W06 independent actual isolation proof

Stacked on accepted narrow text gate PR #10 exact 860b7bc. This candidate
does not touch W07 or the Ops runner branch. It builds a test-only image from
Docker Hub official Python linux/amd64 manifest sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd.
Image pinned by digest, no runtime package installation, no networked build
commands. Actual GitHub-hosted test job verifies the Docker host restrictions
and in-process network/UID/capabilities/read-only/tmp/env probes; runs existing
23 connector, 20 skill, 49 isolation and 26 quarantine tests. The host validates
exact SHA, all counts, runtime OS and Python package inventories, then scans the
exact synthetic receipt; only its approved bytes go to artifact upload after
container removal. The independent host collector has eight local tests.
Docker is not available on the development cloud, so actual isolated execution
requires CI. This is not proof of VPS routing, the full production SBOM or CVE
review, actual customer data, any model invocation, or full W06 acceptance.
The runtime dependency inventory is observed, not independently cleared.
