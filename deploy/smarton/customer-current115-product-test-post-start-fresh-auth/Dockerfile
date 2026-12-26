# Separate dormant auth-only package. No old requester application or host operator.
FROM python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
RUN apk add --no-cache busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 sqlite-libs=3.54.1-r1
COPY deploy/smarton/requirements.customer.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && pip uninstall -y -q pip && rm -rf /tmp/requirements.txt /usr/local/lib/python3.13/ensurepip
WORKDIR /app
COPY internal/auth/oidc_callback.py internal/auth/oidc_challenge.py internal/auth/oidc_identity.py internal/auth/session.py /app/internal/auth/
COPY internal/contracts/service.py /app/internal/contracts/service.py
COPY internal/budget/report.py /app/internal/budget/report.py
COPY internal/runtime/current115_product_test_profile.py internal/runtime/current115_product_test_native_identity.py internal/runtime/current115_product_test_canonical_binding.py internal/runtime/current115_a01_metadata_review_intent.py internal/runtime/railway_mtls_customer.py /app/internal/runtime/
COPY tests/deploy/current115_product_test_post_start_a01_phase_one_only.py /app/tests/deploy/current115_product_test_post_start_a01.py
COPY tests/deploy/current115_product_test_post_start_a01_fresh_customer_app.py tests/deploy/current115_product_test_post_start_a01_fresh_customer_exchange.py tests/deploy/current115_product_test_post_start_a01_fresh_customer_listener.py /app/tests/deploy/
COPY deploy/smarton/customer-current115-product-test-post-start-fresh-auth/entry.py /deployment/fresh-customer-auth-entry.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/python3","-I","/deployment/fresh-customer-auth-entry.py"]
CMD []
