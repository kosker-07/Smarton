# Separate disabled isolated metadata-reviewer realm on existing exact optimized Keycloak base.
# No users, client secrets, real domain or activation path.
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165 AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY --chown=0:0 --chmod=0444 activation-scope.txt /opt/keycloak/smarton-metadata-reviewer-fixture/activation-scope.txt
COPY --chown=0:0 --chmod=0444 smarton-metadata-reviewers-fixture-realm.json /opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json
COPY --chown=0:0 --chmod=0555 entry.sh /opt/keycloak/smarton-metadata-reviewer-fixture/entry.sh
USER 0:0
RUN mkdir -p /run/smarton-metadata-reviewer-fixture && chown 1000:0 /run/smarton-metadata-reviewer-fixture && chmod 0700 /run/smarton-metadata-reviewer-fixture
USER 1000:0
ENTRYPOINT ["/opt/keycloak/smarton-metadata-reviewer-fixture/entry.sh"]
