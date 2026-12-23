# Customer delivery API-key settings, TR/EN

Base exact d3c1385ee4931581c6f4526cd006b4406c1387a1 (017 candidate).
Actual customer Connections view, no new demo/application. Delivery mode
only, no SIWC/developer fallback, no provider interaction or paid action.
Server owns real delivery switch and independent current browser generation,
MFA membership and customer-admin grant. UI cannot activate delivery mode.

GET /v1/admin/provider-key/status exact verified cookie/view-tag response
{deliveryAuthorized:true, configured:boolean, monthlyCapMinor:null|positive
safe integer}. No key/ref/generation/tenant returned. Non-200/malformed/
unverified or bearer mode hides credential form. The status read backend and
017 grant checks are W09's independent work; this frontend does not grant
permission. Actual 017 API status/mutation composition and CI required.
The owner-approved USD 100 total monthly budget (server + model) is an editable
suggested value, not an active model cap until verified server acknowledgement
and status. The actual allocated model cap must be enforced server-side from
remaining budget after verified server cost. Null
means no approved paid dispatch, never unlimited. Exact decimal parser
uses integer BigInt cents; no fractional rounding or implicit currency.
Only positive cap can be submitted from UI.

Visible password input is never populated with a key or stored in any state,
DOM attribute, browser storage, console, clipboard, log or URL. Normal
password entry exists only in the field until explicit submission; immediately
clear field before validation or network invocation, and on cap/revoke,
locale/navigation, refresh, logout, disposal. Pass ephemeral value once to
exact cookie/CSRF/view-tag rotate method; raw API key never returned; HTTPS
and trusted server vault encryption are backend responsibilities. Browser
cannot guarantee physical zeroization of JS strings. No automatic retry for
unknown outcome. Unexpected response fields (including malicious key echo)
are discarded, mark status uncertain, hide form; explicit refresh required.
Successful write must be known exact acknowledgement and matching fresh
metadata before claiming confirmed settings. Revoke requires explicit
two-step action, no implicit mutation.

Original silver Liquid Glass and native controls, TR/EN only. Existing
sidebar Connections entry retained (nine views), responsive compact
controls, visible keyboard focus, no decorative animation, existing pinned
UI/UX Pro Max, Taste Skill and design-motion-principles acceptance retained.

Local Node tests verify exact status shape, malicious extra metadata and
permission denial, cookie-only tag, explicit decimal cap, existing rotate/
cap/revoke no echo/invalid requests. Browser fixture tests actual UI on
localhost HTTPS: admin/no permission, 1440/390/320 TR+EN controls, immediate
password clear before delayed response, no DOM/storage leak from malicious
echo, no retry, exact USD100 suggestion and edited cap, explicit revoke.
Synthetic fixture string only, never actual customer credential or provider
request. Browser script syntax checked; actual hosted Chrome required.
No real key, external request, live customer access, deployment, or bill.
