"""Dedicated customer cluster only; never select the legacy owner database."""
from pathlib import Path
import os
import stat

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "smarton-customer-db.railway.internal"
CA = "/run/secrets/smarton-db-ca.pem"
ROLE_DIR = Path("/run/secrets/roles")
CUSTOMER_ROLES = frozenset((
    "a13_customer_reader", "browser_session_runtime", "connector_audit",
    "connector_reader", "customer_budget_reader", "customer_strategy_requester",
    "ga4_customer_reader", "ga4_report_reader", "gm_customer_draft_reader",
    "gm_final_status_reader", "gm_readiness_reader", "oidc_challenge_runtime",
    "profile_reader", "queue_reviewer", "queue_runtime", "session_issuer",
    "session_resolver", "session_revoker", "snapshot_reader",
))


def params_for(config, role):
    # The old owner host and optional provider/worker roles are rejected before
    # any connection or certificate/file read. The application may configure a
    # subset of the fixed core role inventory when optional features are off.
    if role not in CUSTOMER_ROLES or config.database != "smarton":
        raise ValueError("unapproved customer database role")
    base = dict(config.connections[role])
    if (set(base) != {"host", "port", "dbname", "user", "password", "sslmode", "sslrootcert", "connect_timeout"}
            or base["host"] != HOST or base["port"] != "5432" or base["dbname"] != config.database
            or base["user"] != role or base["sslmode"] != "verify-full" or base["sslrootcert"] != CA):
        raise ValueError("fixed customer database")
    crt = ROLE_DIR / (role + ".crt")
    key = ROLE_DIR / (role + ".key")
    for path in (crt, key, Path(CA)):
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o777 != 0o400 or st.st_nlink != 1):
            raise ValueError("private certificate file")
    cert = x509.load_pem_x509_certificate(crt.read_bytes())
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cert.subject) != 1 or len(names) != 1 or names[0].value != role:
        raise ValueError("client role certificate")
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("client role certificate authority")
    if set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) != {ExtendedKeyUsageOID.CLIENT_AUTH}:
        raise ValueError("client role certificate purpose")
    private = serialization.load_pem_private_key(key.read_bytes(), password=None)
    def spki(public):
        return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(private.public_key()) != spki(cert.public_key()):
        raise ValueError("client role certificate mismatch")
    return base | {"sslcert": str(crt), "sslkey": str(key)}, cert.serial_number
