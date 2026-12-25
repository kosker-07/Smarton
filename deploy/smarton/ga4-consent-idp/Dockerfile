# Official optimized Keycloak profile, independent disabled consent realm.
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165 AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY --chown=0:0 --chmod=0444 activation-scope.txt /opt/keycloak/smarton-ga4-consent-idp/activation-scope.txt
COPY --chown=0:0 --chmod=0444 smarton-ga4-consent-realm.json /opt/keycloak/data/import/smarton-ga4-consent-realm.json
COPY --chown=0:0 --chmod=0555 entry.sh /opt/keycloak/smarton-ga4-consent-idp/entry.sh
USER 0:0
RUN mkdir -p /run/smarton-ga4-consent-idp && chown 1000:0 /run/smarton-ga4-consent-idp && chmod 0700 /run/smarton-ga4-consent-idp
USER 1000:0
ENTRYPOINT ["/opt/keycloak/smarton-ga4-consent-idp/entry.sh"]
