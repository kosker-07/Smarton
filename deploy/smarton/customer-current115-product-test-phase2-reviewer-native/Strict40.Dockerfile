# Separate dormant strict40 reviewer-only image; original package unchanged.
# No customer/owner runtime base, business/PG modules or DB driver.
FROM python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
RUN apk add --no-cache busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 sqlite-libs=3.54.1-r1
COPY deploy/smarton/customer-current115-product-test-phase2-reviewer-native/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && pip uninstall -y -q pip && rm -rf /tmp/requirements.txt /usr/local/lib/python3.13/ensurepip
WORKDIR /app
COPY internal/auth/oidc_identity.py /app/internal/auth/oidc_identity.py
# Exact VerifiedIdentity projection only; future dedicated activated graph
# must explicitly pin this destination blob, not the original PG adapter.
COPY tests/deploy/current115_product_test_phase2_verified_identity_only.py /app/internal/auth/session.py
COPY internal/runtime/current115_product_test_profile.py internal/runtime/current115_product_test_native_identity.py internal/runtime/current115_a01_metadata_review_intent.py internal/runtime/current115_product_test_canonical_binding.py internal/runtime/current115_metadata_review_scope.py /app/internal/runtime/
COPY tests/deploy/current115_product_test_active_scope_contract.py tests/deploy/current115_product_test_profile_compiler.py tests/deploy/current115_product_test_intent.py /app/tests/deploy/
COPY tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py /app/tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py
COPY tests/deploy/current115_product_test_phase2_strict40_container_profile.py /app/tests/deploy/current115_product_test_phase2_strict40_container_profile.py
COPY tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py /app/tests/deploy/current115_product_test_reviewer_native.py
COPY deploy/smarton/customer-current115-product-test-phase2-reviewer-native/entry.py /deployment/phase2-reviewer-entry.py
RUN install -d -o 65534 -g 65534 -m 0700 /run/smarton-product-test-post-start-a01-reviewer-state
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/python3","-I","/deployment/phase2-reviewer-entry.py"]
CMD []
