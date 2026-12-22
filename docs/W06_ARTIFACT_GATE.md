# W06 recovery — independent text artifact gate (T23 subset)

2026-12-22 UTC. Base e803efe00cb9f2748f55694fe4e699c1b2587979.
W06 requires actual isolation, dependency evidence and a pre-output scan.
The existing fixture marker check is not a general artifact quarantine.

This independent candidate adds a text-only gate that rejects unexpected or
unreviewed outputs, invalid hashes, links, nonregular files, oversized files,
malformed JSON, credential-bearing fields and representative token/key/authorization
patterns, including escaped JSON/HTML. It returns only exact approved bytes so
the uploader must not reopen the source paths. Log errors contain fixed codes
only. No production account, credential, network provider, or upload is used.

Local: 26/26 real filesystem tests and 274/274 existing offline/integration tests passed; zero skips or failures on the clean Git checkout. An initial archive-only run lacked Git metadata for three integration evidence records; clean checkout resolved all three. Independent review of the initial CI identified a hard-link acceptance, HTML-entity-encoded JSON credential field gap and a control-character gap; all now have regression tests. Separate exact-head CI required.
This is partial T23 evidence, not full W06/T17/T23/T32 acceptance. It does not
prove absence of all secrets or personal data, handle binary/media, revoke real
credentials, enforce artifact rights, produce a real runtime SBOM or establish
network isolation. It must be integrated at a trusted pre-upload boundary with
a separately reviewed manifest, provenance and customer approval. D11/Ops
independent W06 isolation/SBOM remains open; D03/D02 review this candidate and
reconcile with their current collector. Keep W07 PR #9 unchanged.
