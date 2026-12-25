# GA4 native consent-specific issuer / signed action review
Default OFF. No live customer, provider or release authorization. The
existing native customer realm is not modified. The compiler starts from its
exact pinned MFA/PKCE realm but creates a separate disabled consent realm and
confidential client. A distinct operator must provision a fresh optional
native consent-required scope for a single independently reviewed action.
Exact SQL scope commitment (account, property, stream, platform, time zone,
grant/binding/credential and peer generations) is recomputed before deriving
the action. The native consent display and ID-token-only constant JSON mapper
derive from that reviewed action; no caller query or generic customer
attribute is a claim source. Request's `smarton_action_sha256` is nonauthority;
the existing operator verifies the signed exact claim, issuer/client,
PKCE/nonce/MFA/subject and one-shot current review.
A new generation uses a fresh native scope identity, so a prior native
consent cache does not authorize a new action. The review surface independently
reconstructs the same presentation from the scope commitment and does not
issue customer sessions or authorize collection.

The hosted fixture uses an actual pinned native Keycloak with separate
disposable identity PostgreSQL and TLS loopback, native password + TOTP,
actual approve/decline consent screen, independent WSGI browser binding and
operator/PG16 transition. The exact returned verified consent metadata is
handed to the existing three isolated source/audit/append services, which
only contact a fictional local TLS Google token/Admin/Data fixture; native
second-generation consent is independently revoked before wire. All credentials,
user records and aggregate observations are fictional. No production admin
route, realm/client activation or actual Google/customer handoff is enabled.
Real consent deployment still needs an approved independently supervised
identity admin config and separate protected consent invitation/TLS ingress;
do not enable fixture code on a live host.
