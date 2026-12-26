# Disposable reviewer resource inventory correction

This source-only candidate changes only the fixture's absence detector. Docker typed inventory exits successfully and provides exact JSON records even when a name is not present. The Docker CLI references document the named formatting fields and listing all stopped containers / image tags:
- https://docs.docker.com/reference/cli/docker/container/ls/
- https://docs.docker.com/reference/cli/docker/network/ls/
- https://docs.docker.com/reference/cli/docker/volume/ls/
- https://docs.docker.com/reference/cli/docker/image/ls/

The old inspect-error prose match rejected an actual hosted runner response. Inventory errors, stderr, malformed/ambiguous records, inspect failure and inspect/name mismatch are never absence. Ownership labels and cleanup order are unchanged. A successful inventory with no exact match is the only absence result. Existing-object probes use typed inspect. The local CI test creates only a scratch image, stopped container, empty volume and internal network, then verifies wrong-owner rejection and exact retirement. It never starts a container or activates the customer/reviewer scopes. All review activation pins remain empty.
