# Separate native precursor app package; no live entry with source pins empty.
ARG SMARTON_PRODUCT_TEST_READER_BASE
FROM ${SMARTON_PRODUCT_TEST_READER_BASE}
COPY internal/runtime/current115_product_test_profile.py internal/runtime/current115_product_test_native_identity.py internal/runtime/current115_product_test_native_app.py /app/internal/runtime/
COPY deploy/smarton/customer-current115-product-test-native-app/entry.py /deployment/product-test-native-app-entry.py
USER 0:0
RUN install -d -o 65534 -g 65534 -m 0700 /run/smarton-product-test-native-state
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3","-I","/deployment/product-test-native-app-entry.py"]
CMD []
