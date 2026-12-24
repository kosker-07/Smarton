# SMARTon 078 owner-private fixed-port front channel (default off)

Actual 077 hosted SNI relay diagnostic observed Chromium encrypted ClientHello
on six attempts, zero upstream routes. ECH GREASE is not safely distinguishable
from a real encrypted ClientHello. Do not disable ECH, trust encrypted outer
SNI for demultiplexing, or bypass TLS. 078 uses two separately bound numeric
loopback port listeners and leaves all TLS data opaque.

* 127.0.0.1:443 -> 172.29.241.2:8443 customer; unchanged 075 default mode.
* 127.0.0.1:8444 -> 172.29.241.4:443 exact reviewed issuer only.
* Fixed approved issuer origin: https://smarton-owner-idp.localhost:8444.
  Exact authorization /authorize, token /token, pinned key reference /jwks.
  Token back-channel still connects numerically to .4:443 using exact TLS
  hostname and dedicated approved CA; Host is smarton-owner-idp.localhost:8444.
  No alternate provider, port, redirect, general DNS, automatic fallback,
  customer API, GA4 or advertising actions.
* Both listener sockets bind before activation; if either is occupied, HOLD,
  never stop another service. Drop privileges and limit concurrent slots.
  Owner wrapper verifies exact proxy and private issuer image, network,
  mounts and nonroot identity just before explicit launch. Old 075 path and
  default-off private identity flag unchanged. Old 077 SNI candidate remains
  diagnostic only, not real browser acceptance.
* Browser and issuer must trust exact certificates, enforce issuer Host and
  authorized OIDC semantics; no global ignore-certificate-errors, ECH disable,
  or insecure redirect. The certificate SPKI mechanism in sterile Chromium
  fixtures is narrow test-only; it is not a real owner browser configuration.

Local actual tests: 8 token TLS, 5 dual-port TLS/opaque ClientHello checks.
Chromium locally unavailable, strict hosted required:
SMARTON_REQUIRE_BROWSER_078=1 CHROME_PATH=<actual Chromium> python
tests/unit/test_private_ports_078.py. Use exact DOM/certificate and HTTP
response evidence. Wrong TLS hostname, wrong port, wrong Host remain denied
at the appropriate TLS or actual endpoint boundary; port relay cannot infer
encrypted HTTP. Hosted fixed Docker route and separate controlled browser
must be independently tested. The full actual controlled OIDC run uses
separate dedicated empty PostgreSQL, 024/069 verified local bootstrap and
canonical viewer mapping, private issuer and both actual loopback ports,
provider policy negative tests, real PKCE and RS256/MFA, and 75s relay
cleanup. Use same baseline workflow but set both SMARTON_076_CI_DISPOSABLE=yes
and SMARTON_078_CI_DISPOSABLE=yes for tests/deploy/oidc_077_run.sh only, on a
fresh runner. The regular 076/077 job must remain green separately. No actual
owner/customer account or external provider claims; owner login and operation
remain HOLD until owner-specific identity/consent and PC access are verified.
