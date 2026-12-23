#!/bin/sh
set -eu
umask 077
install -d -o postgres -g postgres -m 700 /run/pg-tls
install -o postgres -g postgres -m 600 /run/secrets/db-server-key /run/pg-tls/server.key
install -o postgres -g postgres -m 644 /run/secrets/db-server-cert /run/pg-tls/server.crt
exec /usr/local/bin/docker-entrypoint.sh postgres \
  -c ssl=on -c ssl_cert_file=/run/pg-tls/server.crt -c ssl_key_file=/run/pg-tls/server.key \
  -c hba_file=/deployment/pg_hba.conf -c password_encryption=scram-sha-256 \
  -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length_on_error=0
