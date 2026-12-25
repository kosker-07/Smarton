# Review-only provider broker process path

This is the concrete worker adapter and separately authenticated local broker
process entrypoint. It does not install, start or enable the product path.
Both ends default OFF. The existing worker and send-deny SQL are unchanged.

The trusted supervisor supplies a root-owned, read-only inherited regular-file
binding descriptor and a connected AF_UNIX SOCK_SEQPACKET socket. The
binding fixes two distinct UIDs/PIDs/start times, exact tenant/subject/job/
worker/generation, independent launch hash/epoch, request/payload/shape hashes
and an absolute expiry. Both ends verify kernel SO_PEERCRED and live process
start ticks; strict canonical bounded JSON framing, no pickle, no credentials,
caller-selected authority or endpoint. Worker sees only a TransportRequest
callable and narrow TransportReply. Socket I/O uncertainty yields UNKNOWN;
no retry. Broker checks independent trusted launch against that exact binding
through the operation. The broker-side CanonicalProviderBrokerAdapter uses
the existing product DeepSeekStrategyTransport (including its TLS callback
and canonical token/receipt rules). It requires an unimplemented concrete
IndependentCanonicalBrokerGateway and is not activated. Literal loopback
fixture adapter only for review.

## Actual next handoff and remaining blocker

`gm_launch.py` presently constructs RoleAttemptRepository and
DeepSeekKeyResolver with mounted decrypt secret in worker. That must not be
used alongside the broker. A reviewed startup composition must instead pass
BrokerWorkerTransport(fd,conn,...) to RoleExecutionCoordinator/worker, remove
master/decrypt/provider-cipher resolution and provider egress from worker, and
provision a separate trusted broker PID/UID with independent DB and key access.
Do not switch the existing worker until that actual handoff is possible.

A14's independent metadata-only request/consume/UNKNOWN rendezvous is not a
real provider or key permit. Existing canonical source and role checks require
session_user role_attempt_runtime. A dedicated broker identity cannot simply
use SECURITY DEFINER, GUC, SET ROLE, or a worker credential as a shortcut.
A reviewed broker-exclusive DB/gateway migration, precise current launch
binding, canonical one-shot after real TLS and durable UNKNOWN/no retry recovery,
then separately approved raw credential and network authority are mandatory.
No such concrete production gateway or binding provisioner is included here.

## Disposable process proof

Root fixture supervisor creates distinct nonroot broker/worker Linux UID
processes, root-owned binding fd and actual Unix socket. Worker installs real
seccomp filter disallowing new non-AF_UNIX sockets. Synthetic decrypt material
is generated and privately stored only by broker child; worker cannot read it
or the private local TLS key. No IP network descriptors passed to worker.
Broker receives exact synthetic launch through injected review-only fixture
authority and sends only to the existing literal 127.0.0.1 cert-pinned TLS
fixture. The tests prove IPC/OS boundary, not authenticated production DB
authority, durable provider dispatch, provisioned production seccomp/service
network policy, or actual customer identity. No real provider/customer/key,
spend or canonical activation. Production gateway must independently enforce
all previously reviewed current/finalization/authorization constraints.
