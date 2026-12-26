# Separate initial reviewer-only fixture, source HOLD. No business role files.
ARG SMARTON_PRODUCT_TEST_READER_BASE
FROM ${SMARTON_PRODUCT_TEST_READER_BASE}
COPY internal/runtime/current115_product_test_profile.py internal/runtime/current115_product_test_native_identity.py internal/runtime/current115_a01_metadata_review_intent.py internal/runtime/current115_product_test_canonical_binding.py internal/runtime/current115_metadata_review_scope.py /app/internal/runtime/
COPY tests/deploy/current115_product_test_active_scope_contract.py tests/deploy/current115_product_test_profile_compiler.py tests/deploy/current115_product_test_intent.py tests/deploy/current115_product_test_reviewer_native.py /app/tests/deploy/
COPY deploy/smarton/customer-current115-product-test-reviewer-native/entry.py /deployment/current115-product-test-reviewer-native-entry.py
USER 0:0
RUN install -d -o 65534 -g 65534 -m 0700 /run/smarton-product-test-reviewer-state
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3","-I","/deployment/current115-product-test-reviewer-native-entry.py"]
CMD []
