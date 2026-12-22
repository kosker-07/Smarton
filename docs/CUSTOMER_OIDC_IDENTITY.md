# OIDC signed identity boundary (provisional)
This is a server-side verifier, not an identity provider or a customer login.
Based on #21 integrated runtime exact 9737db6eef6248edfe42e919a3ed37cc39a726c8.
A trusted authorization-code callback must first validate state, PKCE and the
token exchange over TLS. The verifier only accepts configured RSA public keys
(2048+ bits, RS256) with a known kid, exact HTTPS issuer and single audience,
required signed claims, validated nonce, fresh auth_time, no expired/future or
overlong token, an explicitly accepted provider-specific MFA ACR and signed
amr containing mfa. No arbitrary header-supplied key, issuer discovery,
network call or request-supplied tenant mapping. External stable subject
maps to an explicit server-owned tenant/subject binding; other claims are
not local permissions. The database session adapter separately checks active
membership and grants. Nonce redemption must be atomic, durable, single-use
and tied to the pending verified authorization transaction; the injected
callback returns true only on successful redemption. Any error denies.

This is a deliberately narrower profile than generic OIDC. The customer-owned
IdP must actually support this issuer/key/MFA profile, with explicit key
rotation, authenticated discovery/configuration, validated auth code state
and PKCE, nonce storage, callback and secure browser transport. MFA freshness is
checked at authentication; a future callback must explicitly choose DB session
TTL and re-authentication policy compatible with customer requirements. No provider,
credentials, login route, token exchange, durable nonce store or live session
issuance is configured in this candidate. Forbidden identity/credential
material never enters the public repository. Synthetic tests generate ephemeral
RSA keys locally; no customer claims, no network and no production acceptance.

References: OpenID Connect Core 1.0 §3.1.3.7
https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation ;
PyJWT decode API https://pyjwt.readthedocs.io/en/stable/api.html .
Disposable CI uses distro python3-jwt and python3-cryptography; exact installed
versions are logged. Production dependency pin, SBOM and vulnerability review
remain a deployment gate.
