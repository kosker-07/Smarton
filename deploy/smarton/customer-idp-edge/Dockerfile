# Independently pinned official nginx base already used by reviewed SMARTon proxy.
FROM docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
COPY --chown=0:0 --chmod=0444 nginx.conf /etc/nginx/smarton-customer-idp.conf
COPY --chown=0:0 --chmod=0444 upstream-headers.conf /etc/nginx/smarton-customer-idp-upstream.conf
COPY --chown=0:0 --chmod=0444 activation-scope.txt /etc/nginx/smarton-customer-idp-scope.txt
COPY --chown=0:0 --chmod=0555 entry.sh /usr/local/bin/smarton-customer-idp-edge
USER 0:0
RUN mkdir -p /run/smarton-customer-idp-edge && chown 101:101 /run/smarton-customer-idp-edge && chmod 0700 /run/smarton-customer-idp-edge
USER 101:101
ENTRYPOINT ["/usr/local/bin/smarton-customer-idp-edge"]
