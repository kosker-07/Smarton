# 077 fixed private owner identity token route — review candidate; disabled by default

The 075 isolated customer networks intentionally cannot reach an external
identity issuer. 076 verified a controlled local issuer and did not verify a
real owner identity. 077 is a narrow **private issuer** route; it does not
enable third-party identity egress, GA4, GPT, publishing or advertising.

## Contract

- Reviewed owner-controlled issuer must serve exact issuer
  `https://smarton-owner-idp.localhost`, authorization `/authorize`, token
  `/token`, key reference `/jwks` (keys still explicitly pinned; no discovery).
  It must support the existing MFA/PKCE/client_secret_post/OIDC contract. If
  its real implementation differs, HOLD; do not rewrite requirements blindly.
- Customer token back-channel connects only to existing internal edge
  `172.29.241.4:443`. No DNS, generic CONNECT, external address, forwarding
  proxy, redirect, arbitrary host/path, or trust-store fallback. TLS SNI and
  hostname validated for the exact issuer using an independently approved
  dedicated public CA file `smarton-private-idp-ca.pem` in the existing
  customer secrets directory (root:65534 mode0440). No signing key in the
  customer. Request/response secrets are not logged.
- The application flag `SMARTON_PRIVATE_IDP_ROUTE_ENABLE=1` is accepted only in
  owner-local 074/075, local_chatgpt, delivery unauthorized, GA4 disabled.
  Default 0 rejects the special owner issuer or stray private CA rather than
  silently taking an unpinned path. Existing non-private OIDC modes are
  unchanged; the two internal networks remain internal.
- Actual **owner-private front-channel browser authorization route is not
  provided**. It must be independently reviewed with its exact issuer image,
  certificate, approved authentication/MFA flow, and isolated browser reachability.
  A browser cannot reach Docker edge addresses by default; do not publish the
  issuer or open a network as a shortcut. No external IdP is supplied or
  approved. External-token egress remains HOLD, not enabled by this code.

## Optional gated setup, not performed

After the exact standalone 075 bootstrap/fresh receipt and independent review
of 077, configure the fixed local issuer policy + dedicated CA securely.
Export the private route flag and `SMARTON_LOCAL_077_ISSUER_REVIEWED=yes` only
for approved owner setup. The explicit `identity-network` phase first verifies
the database receipt and creates a stopped customer on the existing internal
edge (customer image must already be built). It creates no issuer.

Owner must separately supply the approved real issuer attached **only** to
`smarton-owner-local-075_edge`, fixed IP .4, no host ports, no privileged or
host-network/PID/IPC container, read-only root filesystem, all capabilities
dropped, no added capabilities/devices, no Docker/containerd socket or
proc/sys/dev mounts, no-new-privileges. Additionally, the configured issuer user must be an exact independently reviewed numeric nonroot UID:GID, its edge NetworkID must match the inspected private network, and its host mounts must be limited to individually reviewed read-only regular bind files (no directories, links, unnamed/named volumes or writable host mounts). Its exact container/image IDs must be provided as
`SMARTON_LOCAL_077_ISSUER_CONTAINER_ID` and `SMARTON_LOCAL_077_ISSUER_IMAGE_ID`.
The 075 `start` phase verifies those, the fixed network identity, and requires
explicit `SMARTON_LOCAL_077_BROWSER_ROUTE_REVIEWED=yes` before start. No actual
owner login can be claimed until this front-channel is independently verified.
No issuer is provisioned by this source, no external connections made.

## Verification boundary

Actual loopback TLS test uses locally generated disposable CA/server certificate
and exact /token request. It exercises positive host/path/SNI; SSRF and
unapproved path/host before socket; actual redirect (one connection only);
untrusted CA and trusted-cert/wrong hostname; insecure context rejected before
socket; default gate and fixed deployable IP/port. It uses no real owner,
provider, customer credentials, or external traffic, and the public route
cannot accept test address/port overrides. This is transport acceptance only;
the new compose/owner route still requires a hosted isolated integration and
actual approved owner front-channel/issuer before use.

### Reviewed mount inventory (required before owner start)
Create root-owned non-group/world-writable `identity-issuer/` and `identity-issuer/files/` under the dedicated owner-local root. Store only dedicated issuer files there, each root-owned regular file, no symlinks/hardlinks. Confidential issuer files must be root:reviewed-gid mode 0440; non-secret public files can be root:root 0444. The customer, operator, database or other host directories must never be mounted. No writable host mount is allowed; optional /tmp tmpfs only. An issuer requiring persistent writes is HOLD pending separate review. The root-owned non-writable `identity-issuer/mount-inventory.json` must contain exact schema, numeric uid/gid, exact reviewed image ID and each read-only file/destination:

```json
{"schema":1,"uid":65534,"gid":65534,"image":"sha256:<reviewed image digest>","mounts":[{"file":"issuer-cert.pem","destination":"/run/owner-issuer/issuer-cert.pem","readOnly":true}]}
```
Review actual protected files outside GitHub. Set `SMARTON_LOCAL_077_ISSUER_MOUNTS_SHA256` to the exact independently approved manifest SHA-256. Do not generate approval from unreviewed Docker inspect output. Verification checks exact image/user/edge/host isolation and mount inventory, no content printed. Front-channel review remains HOLD until separately confirmed. Unit fixtures do not verify a live owner issuer.

