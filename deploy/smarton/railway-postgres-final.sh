#!/bin/sh
# Official entrypoint invokes postgres through PATH. Eliminate admin password
# exported by file_env before *every* actual postgres binary exec, including
# the long-lived final process. pg_ctl's transient init is separately tested.
set -eu
set +x
unset POSTGRES_PASSWORD POSTGRES_PASSWORD_FILE PGPASSWORD
exec /usr/local/bin/postgres "$@"
