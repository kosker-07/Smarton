# Fixed no-credential relay. Independently reviewed private host scope only.
ARG SMARTON_PRODUCT_TEST_READER_BASE
FROM ${SMARTON_PRODUCT_TEST_READER_BASE}
COPY tests/deploy/current115_product_test_private_phase_relay.py /app/tests/deploy/current115_product_test_private_phase_relay.py
COPY deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json /app/deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3","-I","/app/tests/deploy/current115_product_test_private_phase_relay.py"]
CMD []
