# Owner-private browser front-channel, 077 follow-up (default OFF)
Base: ded2eaf227d014c42aeed80cf17433904345a912. No real owner login,
external IdP, GA4, GPT, publication, spend, new production or PC activation.

The ordinary 075 relay remains unchanged: it forwards only to the customer
proxy. When the separately reviewed private issuer mode is explicitly
enabled, the existing owner shell revalidates the exact proxy image+edge
and the approved issuer container, immutable image, exact nonroot user,
protected reviewed mount inventory and same edge ID just before launching
the new dedicated foreground, privilege-dropping 077 SNI relay.

The only listener is 127.0.0.1:443; the two immutable upstream targets are
smarton.localhost -> 172.29.241.2:8443, and
smarton-owner-idp.localhost -> 172.29.241.4:443. There are no arbitrary IP,
hostname, port, HTTP Host or URL overrides, no DNS-based routing, proxy
CONNECT, TLS termination or TLS secrets. The initial TLS ClientHello is
parsed under strict 5-second, 32 KiB and 8-record bounds; duplicate,
unknown, absent, malformed or encrypted SNI is rejected before the upstream
connection. Both exact host strings are compared as ASCII. The untouched
wire is then passed to the exact TLS endpoint. Browser certificate trust and
OIDC checks remain end-to-end. The issuer must independently require its
exact HTTP Host and authorized OIDC endpoints/flow; the SNI relay cannot
inspect or approve encrypted HTTP. A wrong Host must not select another
route. No listener on LAN or Internet; no automatic service.

Controlled validation: local actual TLS for both hosts through the relay,
separate leaf trust and hostname checks, wrong trust denial, unknown SNI and
plaintext denial before upstream, wrong HTTP Host stays on selected TLS
backend and fixture rejects 421, fragmented real ClientHello forwarded
unchanged. 6 tests pass, Chromium not available locally (broken wrapper).
The explicit hosted gate must set SMARTON_REQUIRE_BROWSER_077=1 and
CHROME_PATH to an installed real Chromium executable, then run
python tests/unit/test_private_sni_relay_077.py. This uses only sterile
ephemeral loopback fixture TLS servers and uses two exact test leaf SPKI
pins (no globally ignored TLS errors or owner trust change). Any missing
browser, timeout or wrong DOM is a fail. Python TLS tests use CA/hostname
verification. Neither test fixture is the owner issuer nor uses real data.
The actual Docker fixed-address path still needs an isolated hosted Compose
integration with exact proxy and issuer endpoints; the default-off 076 CI
does not enable this new branch.

Owner setup: obtain independent review of relay and actual issuer image,
nonroot configuration, protected mount manifest, dedicated public CA and
RS256/MFA/PKCE client_secret_post policy. Securely configure owner browser's
certificate trust for the exact private names (no ignore-certificate-errors
or fixture pins in a real browser). Independently verify Linux/WSL host
loopback reachability from that browser, trust and exact issuer Host rejection.
Ensure no unrelated port-443 listener; hold if occupied, never stop another
service. Existing owner-local 075 database identity, protected local marker,
separate role-specific owner onboarding attest/approve/apply, no production
authorization, and all existing review flags remain required. Owner must
provide exact approved identity/subject and independently verified MFA and
TLS. SMARTON_LOCAL_077_BROWSER_ROUTE_REVIEWED=yes is not proof of a real
login; set only after independent controlled review. Actual owner deployment
and identity-specific login remain HOLD; no external access requested.
