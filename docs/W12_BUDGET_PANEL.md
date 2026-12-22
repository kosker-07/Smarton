# W12 customer budget ledger view — read-only, scoped, not actual provider cost

Frontend continuation on exact #49 corrected 0809d0282b32d28877f9cb8f747059b272e2095d,
retaining the W12 queue view descended from #45. No backend migration or authority
is modified here. The 013 report repository and actual HTTP composition
are separate reviewed work.

Approved exact read endpoint:
GET /v1/budgets/{kind}/{YYYY-MM-01}/{currency}
(kind operating|ads; year 2000–9999; currency USD/EUR/TRY/GBP/AED).
The UI requires explicit category, reporting month and currency; no automatic
scope defaults, query strings, tenant/subject/grant IDs or generation are
transmitted. The existing bearer client and HttpOnly cookie/view-tag fence
are retained; the exact GET path is protected by the existing bridge. No
budget mutation, reservation, payment, provider call or publishing action
is implemented or authorized. Backend must independently derive the exact
authenticated member and current scoped grant; client scope is only a
report selector. Missing endpoint, 401/403/404/503, malformed or late
responses remain unavailable.

Strict schemaVersion:1 response contains only kind, periodStart, currency,
unit=minor_currency_unit, capMinor, heldMinor, settledMinor, unknownHeldMinor,
unknownHoldCount and availableMinor. All are bound to requested selection;
all six numeric values are nonnegative safe integers. Exact BigInt arithmetic
checks held+settled+available=cap; unknownHeld<=held; unknown count and amount
both zero or both positive; count<=unknownHeld. Duplicate JSON or unexpected
fields fail closed. Only verified amounts are shown. Two-decimal currency
rendering uses integer quotient/remainder and Intl currency parts; safe
maximum minor units are not rounded via binary floating division.
Unknown reservations are a subset of reserved funds and never summed twice.
Settled ledger amounts are expressly **not** independently verified provider
costs, active ad spend, campaign performance or estimates. The categories
and currencies never get combined.

Budget data and its exact selected scope are staged per request, bound to
the account generation and current bearer/cookie binding. Refresh, logout,
selection change or authenticated cookie replacement clears or invalidates
prior results. Late A cannot overwrite B, including when locale/navigation
rerenders. Scope selection is in memory only, no browser storage, no
auto-read after session refresh. Existing cookie mode never receives raw
token. Authorization and real provider/customer access are not inferred.

Design: original approved silver Liquid Glass, SMARTon wordmark, TR/EN
only. Prior pinned UI/UX Pro Max 9e49c6c9fe950f558a5f0806ad02ff81a6f61227
native controls/visible focus/compact mobile scope selection; Taste Skill
bada7b70eb0c0f0d59ebfeac5c3022d54646b0eb ledger-room and single local status,
honest unknown; Design Motion Principles 4a9ca879f24a361f4dca4174fe2da0f67b5ddee3
no decorative animation and existing reduced-motion override. Accessible
labels, 44px controls, responsive ledger cards, no wide table. Existing
pinned design audit/browser workflow remains unchanged.

Local: 63 JavaScript transport/locale tests and 13 Python bridge tests.
Browser HTTPS fixture extends real Chrome suite at 1440/390/320 TR/EN:
explicit scope only, zero/positive/denied/unavailable amounts, native control
target and no horizontal overflow, no provider cost claim, cleared logout,
delayed A after B while locale/navigation changes. Test fixture is not
real provider/customer data; actual PostgreSQL/HTTP and Chrome exact CI
remain required. Local browser script syntax passes; actual Chromium
binary is absent. No live route activation or deployment.
