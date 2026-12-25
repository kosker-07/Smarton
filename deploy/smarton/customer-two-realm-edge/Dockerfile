FROM docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
COPY --chown=0:0 --chmod=0444 nginx.conf /etc/nginx/smarton-two-realm.conf
COPY --chown=0:0 --chmod=0444 upstream-headers.conf /etc/nginx/smarton-two-realm-headers.conf
COPY --chown=0:0 --chmod=0444 activation-scope.txt /etc/nginx/smarton-two-realm-scope.txt
COPY --chown=0:0 --chmod=0555 entry.sh /usr/local/bin/smarton-two-realm-edge
USER 101:101
ENTRYPOINT ["/usr/local/bin/smarton-two-realm-edge"]
