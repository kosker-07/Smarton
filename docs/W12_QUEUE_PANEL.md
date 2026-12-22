# W12 customer Agents & activity — scoped job-count readout only

Base exact #45 25722396266291a6178f15c97c09538a34bfe5fd. This integrated candidate combines the scoped actual PostgreSQL queue status
backend with frontend and existing optional cookie transport; not a full agent
console. Backend and frontend remain independently reviewed.

GET /v1/jobs/status expects HTTP 200 with exactly one counts object and the
seven keys planned, running, review_pending, accepted, retry_wait, failed,
unknown_external. All must be nonnegative safe integers; duplicate JSON,
additional keys, omissions, negative/fractional/unsafe counts, strings and
malformed responses cannot produce a number. For authorization, absent
endpoint, unready or uncertain response all counts remain unavailable;
verified zero renders as zero. No aggregate total is inferred, no worker
or agent ID/health/role, throughput, model telemetry, campaign result or
sample values are claimed. Remaining P12 views still show truthful unavailable.

The existing bearer transport is retained. Cookie bridge treats this exact
GET as protected, forwarding only after matching exact current request tag
to opaque HttpOnly session; no raw browser bearer, identity or storage is
introduced. Existing same-origin credentials, bounded JSON, mandatory
pre/post status and response-tag fencing are reused. Panel binds the count
request to the verified account generation and exact initial session
binding; results are staged in local variables and committed only for the
current generation. Refresh/logout immediately clear prior counts. Locale
or navigation rerenders cannot resurrect late old-session counts. The integrated backend enforces exact authenticated tenant/subject/scope,
fresh grant and safe bounded count aggregation. The separate real PostgreSQL
HTTPS fixture proves authorization; the browser fixture does not prove DB
behavior. Both exact-head jobs must pass. Sign-in/public IdP/provider and live release
remain HOLD.

Design: original silver Liquid Glass, original SMARTon wordmark, no
campaign-language selector beyond existing TR/EN interface. Prior pinned
UI/UX Pro Max (9e49c6c9fe950f558a5f0806ad02ff81a6f61227) guidance, including
the separately executed contextual status/mobile scan search, applied as a
compact read-only ledger with one local accessible status badge and no wide
table. Taste Skill (bada7b70eb0c0f0d59ebfeac5c3022d54646b0eb) switchboard /
ledger-room principles: no invented data, clearly scoped readout, visible
unknown state. Design Motion Principles
(4a9ca879f24a361f4dca4174fe2da0f67b5ddee3) preserved: no decorative motion,
native controls, visible focus and reduced-motion rules unchanged. No
third-party code/branding added. Existing pinned browser/design audit CI
still runs; no relaxed gates.

Local: 57 JS transport/locale tests, 12 cookie bridge unit tests. Chromium
fixture extends actual localhost HTTPS browser suite: 1440/390/320 TR/EN
verified zero, positive counts, unavailable, no horizontal overflow and
one local status, delayed A response after verified B plus locale/navigation,
logout fence. Test server returns synthetic queue counts, never deployed.
Browser script syntax passes; actual Chromium binary unavailable locally
(wrapper exists but executable is absent); require exact CI. No external
API, live customer, real provider, data, spend, schema or deployment.
