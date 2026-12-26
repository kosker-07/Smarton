FROM postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
RUN apk add --no-cache busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 krb5-libs=1.22.5-r0 openssl=3.5.10-r0 libssl3=3.5.10-r0 libcrypto3=3.5.10-r0
COPY --chown=0:0 --chmod=0555 entry.sh /usr/local/bin/smarton-prospective115-native-a01-metadata-review
ENTRYPOINT ["/usr/local/bin/smarton-prospective115-native-a01-metadata-review"]
CMD []
