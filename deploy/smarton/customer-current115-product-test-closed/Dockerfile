# Derived only from exact locally built and inspected customer reader image.
# No source downloads, credentials, real config or active service entrypoint.
ARG SMARTON_PRODUCT_TEST_READER_BASE
FROM ${SMARTON_PRODUCT_TEST_READER_BASE}
COPY internal/runtime/current115_product_test_profile.py /app/internal/runtime/current115_product_test_profile.py
COPY deploy/smarton/customer-current115-product-test-closed/entry.py /deployment/current115-product-test-entry.py
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3","-I","/deployment/current115-product-test-entry.py"]
CMD []
