# Official Keycloak 26.8.4 manifest pinned from Quay. No user data or secrets.
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165 AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY --chown=0:0 --chmod=0444 activation-scope.txt /opt/keycloak/smarton-customer-idp/activation-scope.txt
COPY --chown=0:0 --chmod=0444 smarton-customers-realm.json /opt/keycloak/data/import/smarton-customers-realm.json
COPY --chown=0:0 --chmod=0555 entry.sh /opt/keycloak/smarton-customer-idp/entry.sh
USER 0:0
RUN mkdir -p /run/smarton-customer-idp && chown 1000:0 /run/smarton-customer-idp && chmod 0700 /run/smarton-customer-idp
USER 1000:0
ENTRYPOINT ["/opt/keycloak/smarton-customer-idp/entry.sh"]
