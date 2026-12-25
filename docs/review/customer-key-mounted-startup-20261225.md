# Customer key mount materialization proof (review only)

Current separate gateway and key enrollment images are nonroot 65534:65534.
The existing reader materializer creates files owned by its own UID and accepts
only its bounded reader certificate/identity inventory; the native IdP and edge
materializers likewise have their own app-UID files and allowlists. None may
be reused as-is to create **root-owned**, per-service gateway and key-enrollment
mounts. Do not relax expected owners, runtime UID, roles or secret inventory.

This additive candidate tests a trusted root supervisor on disposable, synthetic
fixture input. It accepts a fixed fixture gate and two exact, non-overwriting
inventories beneath an already protected root-owned directory descriptor. It
publishes each directory only after all files have root ownership and group
65534 read access (0750 directory / 0440 file), never mixes gateway with
enrollment files, rejects ambient provider/configuration secrets, and accepts
only the fixed fake tenant/subject and reviewer fixture password. No real
secret, customer, provider gateway, persistent volume or live activation may
use this review helper.

The hosted proof builds the unchanged reader and key-enrollment images and
mounts only the corresponding synthetic inventory read-only into each actual
image, using its own original default UID, no capability, no escalation and
no runtime network. It exercises the actual unchanged gateway loader and
the actual enrollment scope/file/certificate parsers plus TLS contexts; cross
mounts must fail. This is a **mount/consumer startup preflight**; actual image
entrypoints, PostgreSQL, public services and provider calls are deliberately
not started. The earlier full v4/v5 three-image product proof is separate.
Current local Python compile is syntax only; claim hosted results solely from
the matching exact CI. No existing source, Dockerfile or service manifest was
modified.

## Platform gap (still HOLD)

Railway's official [private networking guide](https://docs.railway.com/networking/private-networking/how-it-works)
documents private DNS and dual-stack IPv4/IPv6 in newer environments; older
environments have IPv6 only. It does not establish a stable pinned private
literal IPv4 across restarts for this specific deployment. The [volume
reference](https://docs.railway.com/volumes/reference) documents mounted
persistent storage and nonroot volume-permission considerations, including
a root UID override. It does not establish the exact read-only, root-owned
per-service secret mount with isolated local-operator peer socket required by
the current images. A platform-provided injected variable or root UID override
is not equivalent to these boundaries. The documented sealed variables
([variables](https://docs.railway.com/variables)) are available to builds and
deployments, not proof of the required protected mount isolation.

Do not infer that Railway can never support a suitable alternate implementation;
the verified requirements above are simply not proven on the actual managed
customer services. A separately reviewed host supervisor on an isolated
approved VPS could provision these distinct mounts and the private network,
with nonroot read-only containers and strictly local peer operators. Its
secure real credential enrollment, exact private IP/PKI, independent role
approval, operating costs, DNS, service integration and actual restart/rotation
evidence remain separate approval/verification. Never switch hosting or deploy
from this fixture.
