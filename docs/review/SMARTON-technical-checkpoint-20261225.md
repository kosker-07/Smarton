# SMARTon technical review checkpoint — 25 December 2026

**Delivery state:** the 18:00 TRT technical target was missed. Continue the existing product, not a new scope. The review branch is not a deployed or canonical production state; each actual test below is disposable and uses synthetic data. No real customer, API key activation, external model call, advertising spend, or live DNS/deployment authorization is inferred.

## Verified actual review gates

| Component | Exact evidence | Boundaries |
|---|---|---|
| Native issuer + business DB + reader/key service + private GA4 roles/offboarding | [266/266](https://github.com/kosker-07/Smarton/actions/runs/51803887027), source 93de5f30765dbaa195d38988e7fda98a636d1328 | Actual native synthetic password/MFA, four signed callback verdicts, PG16, six GA4 mTLS network identities and three local offboard peers together; actual Google/customer false. |
| Independent host Compose operator topology | [34/34](https://github.com/kosker-07/Smarton/actions/runs/51805067079), source 1f6aa36903cd240150eddeb3b3edf816e0397426 | Actual scratch peer database and nonroot role UIDs. Each actor profile alone; no actual product startup. Trusted branded issuer HTTPS route still required. |
| Managed local strategy workflow | [931 recorded / 906 distinct](https://github.com/kosker-07/Smarton/actions/runs/51798261968), source b180f33f | A01/A02/A13/A14/GM synthetic local callbacks, PG16 and Chromium; no real DeepSeek/OpenAI. |
| OpenAI A13 alternate | [102/102](https://github.com/kosker-07/Smarton/actions/runs/51804544210), source 6aeb53d47ce568da38d625823cda7368ce96452b | Canonical owner plan/hold/claim/attempt, budget/current/worker ciphertext denials. No send. |
| OpenAI A01 alternate co-installed with verified A13 | [80/80](https://github.com/kosker-07/Smarton/actions/runs/51805351637), source 87aa7ba67c23e0088c1326cded201e3618c6f3e8 | Current consent/source/hold/claim and A13 pins before/after; no provider send or actual A01 result. Remaining A02/A14/GM. |
| Prospective strategy/vault catalog and isolated provider writer split | [140 scoped checks](https://github.com/kosker-07/Smarton/actions/runs/51802325707); [27 new SQL checks](https://github.com/kosker-07/Smarton/actions/runs/51804245728), source dc6c3646b22d471318d17181ca0172e84f2e98dd | The earlier 10 compatibility checks explicitly assert key-gateway HOLD; SQL role split preserves shared budget write and isolates 4 OpenAI/2 DeepSeek RPCs. Native gateway adapter same-profile mTLS proof pending; nullable preinstall check correction assigned. |
| Independent GA4 source/audit/append and offboard-before-wire | [50/50](https://github.com/kosker-07/Smarton/actions/runs/51798962226), [16/16](https://github.com/kosker-07/Smarton/actions/runs/51801908723) | Actual local Google-labelled TLS fixture; real Google=0. Independent product service/consent ceremony still being assembled. |

Additional reviewed components: exact OpenAI metadata registry 53/53, protected two-image fixture mounts 29/29, broker peer isolation 38, fixture-only A14 broker canonical metadata 123 + 7 (no send), independent A06 copy/review 39/39 (not a runnable managed role).

## Next exact integrated acceptance

1. One fresh profile installs the pinned canonical sequence and reviewed overlays without weakening any catalog, consent, or budget fences. Verify actual separate provider writer roles and the **new approved gateway image startup, status and rotation on that very catalog** (not the older isolated key-service schema); unrelated provider operations and direct raw table/key reads denied. Shared monthly cap and measured server subtraction reconciled.
2. The actual customer reader starts with all 19 exact read/request roles and signed synthetic native customer, requests a strategy, independent approved START opens only the mapped jobs, customer status and approved result reflect actual state. No fabricated accepted draft.
3. Provider-aware managed stages use restricted broker-only current/claim/terminal and independent worker custody, with synthetic approved provider callback and receipt/cap on the same stack; revoke-before-send denies network bytes. GM needs its independently reviewed current/commitment/source fence. Preserve production dispatch deny gates until actual approval/readiness. Do not infer all 15 specialists + GM from five stages.
4. Independent GA4 consent-specific UI/issuer and source/audit/append role services are separate processes with protected mounts; exact action consent, scope, signed claim, current grant and revocation-before-wire proof. Real Google permissions/data are separate.
5. Pin actual host-supervised image identities, isolated volumes, protected inputs, fixed TLS host routes and local peer credentials. Then separately verify actual customer authorization, genuine Google/Apple/Firebase/Ads data grants, real provider funding and customer-specific credential enrollment, public DNS/HTTPS, and release approval. Only then label live acceptance.

The original production owner service, main branch and other projects are unchanged. Do not add unrelated features, create duplicate Google streams/accounts, copy real credentials to source, or publish/spend. Technical work remains in progress.
