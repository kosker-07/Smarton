# Accepted draft display, version 1 (proposal, not installed)

Follows ROKY 8046329065. It is a separate contract, not a change of W10.

**Problem.** Finished work keeps its five-minute run time as an expiry. About five minutes after the last source job
was queued, the accepted customer draft answers 404 although nothing was revoked.

**Rule.** The run time limits doing work. It does not limit reading one accepted result, if somebody separately
allowed exactly that. `ACCEPTED` alone gives nothing: without a display approval the answer stays 404.

| Part | Content |
|---|---|
| `gm_accepted_display` | One row per accepted draft: customer, person, job, generation, draft hash, shown-content hash, reviewer, approver, reading program, start, end, revocation |
| `gm_display_approver` | One private login, two functions: approve and revoke. Its tenant/person is enrolled once by the offline operator, not selected by a caller |\n| `gm_display_principal` | Singleton binding of the private login to one active independent approver. No row means disabled |
| `read_gm_accepted_draft_v1` | Replaces the old function in the reader's rights; the reader still has exactly one |
| `gm_shown_*` | Copies of ten existing rule functions |

**Differences of the copies.** The run time of finished work is not asked again (the 009 check and the A14 expiry
list); only `ACCEPTED` counts; only the customer draft reader may call them. The install script makes the copies from
the installed functions, refuses any that is not a reviewed version, and refuses if a replacement does not fit exactly.
If an original changes later, the reader closes until the copies are reviewed.

**Unchanged.** 009, W10, the old reader, registering, writing, accepting, promoting and sending. The consuming job keeps
its own run time and lease.

**Limits asked at every read.** Session, membership, queue grant, evidence approval, each source consent and revocation,
A13 handoff, GA4 binding, grant, generation and age, receipts not older than 24 hours, exact hashes, independent test and
PASS. The reader takes the newest draft that has a display approval: a newer request does not hide it, and when that
approval is over or taken back no older draft comes back. The display approval ends after at most 24 hours, never later than 24 hours after the draft and never
after the queue grant. It is not renewed; a revoked one is final.

**Off by default.** No login or enrollment is created. The customer program uses the new reader only with
`SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1=1`; without it, on a database with this version, the program is not ready. For this restricted single-customer deployment, an authorized offline operator must verify the independent approver's real identity, privately provision their dedicated DB login (never a shared customer, worker, reviewer or server credential), and enroll the exact tenant/person using `snapshot_owner` with the tenant bound. The approved actor must have an active `gm_display_approver` membership. Both approval and revocation must match the enrolled identity, and display also checks the active enrollment under a row lock. Caller-supplied labels cannot grant authority. The normal operator can permanently disable the enrollment; no online rebind or re-enable is available. Credential rotation or multiple approver identities require a separate, reviewed provisioning contract. The tests prove restricted DB identity binding, not a real identity provider sign-in or live provisioning.

**Not solved here.** The status line of 054 still says "accepted, stale" after the run time. Who gives the approval in daily work is not decided.

**Back.** The down file restores the reader's old right and refuses if a display decision or identity enrollment is recorded. A production rollback cannot silently erase this authorization history.
