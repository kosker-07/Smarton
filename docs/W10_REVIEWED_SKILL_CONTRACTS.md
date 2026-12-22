# W10 provisional: declarative skills and normalized GPT outputs

## Source and scope
Base candidate: SMARTon #21 exact 9737db6eef6248edfe42e919a3ed37cc39a726c8.
P04 role definitions, P06 activation checklist, P07 gateway output and P17 W10
govern this work, with CR-17 GPT-only initial routing. The isolated P05 manifest
at 11cd3087b2640a27bccc4608ed41dab376896860 has SHA-256
2cd9347075ecf319aaa5504738a1b5a7effdd0dc23a3b170cd30b14218e9a6e5:
39 original draft entries are pending, not runtime-cleared. No upstream
script, prompt, executable, installer or dependency is imported.

Three P05-derived original, inert candidate workflows are staged under
internal/skills/candidates (GM strategy, A06 copy, A15 independent review
proposal). Their exact original P05 blob and candidate bytes are indexed.
They remain **PENDING, not activated**. A13 aggregate proposal is a permitted
future role capability, not an active contract. Additional roles require
independent scoped reviews and explicit role proposal allowances.

## Composition contract
A trusted server release config passes ReviewedSkillLoader the approved
manifest bytes, their independent release SHA-256, a mapping of immutable
content bytes keyed by SHA-256 and an acknowledged audit sink. No file paths,
URLs, untrusted prompt text or executable code is evaluated. Manifest entries
bind exact source repo, commit, blob and path; license marker, roles, pinned
contract and recursively cleared dependency graph; separate immutable
receipt binds the same entry, independent author/reviewer, rights, privacy,
injection, dependency and non-executable checks. The receipt's real reviewer
identity/authority and external approval must be established by the
deployment process; self-asserted data does not substitute for that process.
A denied or unavailable audit sink cannot disclose a loaded contract.
Load audit records use reviewed IDs, pin and reviewer, not raw caller input.
That is a load audit only, not an output/dispatch authorization. Output
normalization is a pure validation function without an audit sink or I/O.
Before persistence/dispatch a future worker composition must independently
record the exact output artifact, route, validated policy and usage, and
obtain the applicable broker audit acknowledgement. A LoadedContract
dataclass alone is not proof of review; composition must use the loader.
The output validator also enforces the hard per-role proposal ceiling even
with an internally forged or corrupted dataclass.

OutputPolicy is trusted server-side context: the loaded reviewed contract,
authorized evidence IDs, exact already registered artifact hashes, allowed
next task IDs and approved GPT routes. reply_schema describes the closed
structural JSON schema; normalize_reply enforces it and semantic checks:
no duplicate keys, extra fields, untrusted evidence, unknown tasks, unauthorized
actions, fake usage, external actions, or accepted/executed claims. The model
may return DRAFT or BLOCKED only. A15's eventual PASS/FAIL verdict requires
a separate authenticated independent evidence review; never infer that from
model text. Usage is trusted measured adapter telemetry, or null when absent.
No provider is contacted by this module. Model outputs make suggestions,
not tool calls. Existing W09 broker remains mandatory for any future tool
execution and must independently enforce current tenant/grant/scope.

## Evidence and remaining gates
29 local tests cover dependency/manifest tamper, missing clearances, cycles,
role boundaries, safe audit, pending inventory, same-contract GPT primary/
fallback normalization, policy violations, usage and malformed output.
Tests use explicitly fake fixture author/reviewer evidence and model replies;
they do not certify real skills, provider authentication, model quality,
actual billable telemetry, independent reviewer role, unattended deployment
or T27 live execution. T32 bounded loader negatives are executed locally;
the real P05 clearance remains open. W09 exact accepted broker integration,
actual GPT primary/fallback execution, independent approval for the P05
subset, and connection of loader to durable worker service remain downstream.
