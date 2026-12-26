# Closed-by-default separate normal product test native identity image.
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165 AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY --chown=0:0 --chmod=0444 customer-current115-product-test-native-idp/smarton-product-review-test-realm.json /opt/keycloak/data/import/smarton-product-review-test-realm.json
COPY --chown=0:0 --chmod=0555 customer-current115-product-test-native-idp/entry.sh /opt/keycloak/smarton-product-test-idp/entry.sh
USER 0:0
RUN mkdir -p /run/smarton-product-test-idp && chown 1000:0 /run/smarton-product-test-idp && chmod 0700 /run/smarton-product-test-idp
USER 1000:0
ENTRYPOINT ["/opt/keycloak/smarton-product-test-idp/entry.sh"]
