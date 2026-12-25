# GA4 consent-specific interactive surface — review only

This review-only WSGI surface binds the existing `GA4ConsentOperator` to a
single browser ceremony: fixed consent HTTPS hostname, exact opaque action
SHA-256 and explicit read-only sessions purpose, POST approval with same-origin
CSRF/browser binding, then separately bound consent realm/client, PKCE/nonce/
state and exact issuer/optional opaque native session hint. Only the existing
operator can verify an actual signed exact consent claim and commit metadata;
the surface never issues a customer session, echoes token/verifier/code,
authorizes collection, or makes a Google request. Browser pending state is
ephemeral and one-shot; restart/unknown result cannot retry a burned action.
The fixture gate requires the exact synthetic identity, not a production app.
No production route/launcher/image is enabled.

The opt-in test branch in the existing operator harness exercises this handler
using the actual PG16 current-approval/nonce/token-digest transitions and local
TLS synthetic consent-specific issuer. The issuer's fixture-signed approval is
not an interactive native Keycloak consent authenticator or evidence of real
human consent. The opaque action digest and purpose are shown; a real ceremony
must display the independently reviewed human-readable exact property and
stream/account/approved scope and bind that reviewed presentation to the
signed action claim, not derive arbitrary text from an untrusted URL.

Remaining HOLD: separately reviewed native consent realm/client, authentic
action-display/approval authenticator and signed claim mapper (not a generic
user attribute or caller-controlled query claim), exact independent owner
approved scope/review and tenant identity enrollment, actual browser/TLS
ingress and secure service supervisor, and same-profile proof. No real customer
consent or Google credentials, no provider/runtime dispatch, no spending or
production. Do not reuse generic customer sign-in or enable this fixture on a
live host.
