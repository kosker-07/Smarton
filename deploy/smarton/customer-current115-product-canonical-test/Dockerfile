# Separate closed customer request test app based on exact local customer image.
ARG SMARTON_PRODUCT_TEST_READER_BASE
FROM ${SMARTON_PRODUCT_TEST_READER_BASE}
COPY internal/runtime/current115_product_test_profile.py internal/runtime/current115_product_test_native_identity.py internal/runtime/current115_a01_metadata_review_intent.py internal/runtime/current115_product_test_canonical_binding.py internal/runtime/current115_product_test_business_roles.py internal/runtime/current115_product_test_canonical_customer.py /app/internal/runtime/
COPY deploy/smarton/customer-current115-product-canonical-test/entry.py /deployment/current115-product-canonical-test-entry.py
COPY tests/deploy/current115_product_test_canonical_session_witness.py /deployment/current115-product-test-session-witness.py
USER 0:0
RUN install -d -o 65534 -g 65534 -m 0700 /run/smarton-product-test-canonical-state
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3","-I","/deployment/current115-product-canonical-test-entry.py"]
CMD []
