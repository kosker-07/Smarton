# Separate optimized issuer pair edge; fixed normal consent form route only.
FROM postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93 AS pki
RUN apk add --no-cache openssl=3.5.10-r0 libssl3=3.5.10-r0 libcrypto3=3.5.10-r0
FROM docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
COPY --chown=0:0 --chmod=0444 customer-two-realm-edge-optimized/nginx.conf /etc/nginx/smarton-two-realm.conf
COPY --chown=0:0 --chmod=0444 customer-two-realm-edge/upstream-headers.conf /etc/nginx/smarton-two-realm-headers.conf
COPY --chown=0:0 --chmod=0444 customer-two-realm-edge-optimized/activation-scope.txt /etc/nginx/smarton-two-realm-scope.txt
COPY --chown=0:0 --chmod=0555 customer-two-realm-edge/entry.sh /usr/local/bin/smarton-two-realm-edge
COPY --from=pki /lib/libc.musl-*.so.1 /opt/smarton-pki/lib/
COPY --from=pki /usr/lib/libssl.so.3 /usr/lib/libcrypto.so.3 /opt/smarton-pki/lib/
COPY --from=pki /usr/bin/openssl /opt/smarton-pki/openssl
USER 101:101
ENTRYPOINT ["/usr/local/bin/smarton-two-realm-edge"]
