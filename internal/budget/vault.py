"""017 Customer Vault — AES-GCM encrypted credential storage.

No plaintext secrets in storage. No raw secret retrieval.
Only status and encrypted blobs are exposed.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


Status = Literal['active', 'expired', 'revoked', 'rotated']


@dataclass(frozen=True)
class CredentialRef:
    """Reference to a stored credential (no secret)."""
    tenant_id: str
    credential_name: str
    provider: str
    status: Status
    key_version: int
    created_at: int
    updated_at: int
    expires_at: int | None


@dataclass(frozen=True)
class EncryptedCredential:
    """Encrypted credential blob for secure transfer."""
    ciphertext: bytes
    nonce: bytes
    associated_data: bytes | None
    key_version: int


class VaultError(Exception):
    """Vault operation failed."""


class VaultKeyError(VaultError):
    """Key derivation or access failed."""


def _derive_key(master_key: bytes, tenant_id: str, key_version: int) -> bytes:
    """Derive tenant-specific key from master key using HKDF.
    
    In production, master_key comes from HSM or customer-controlled KMS.
    """
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=key_version.to_bytes(4, 'big'),
        info=f'smarton-vault:{tenant_id}'.encode(),
    )
    return hkdf.derive(master_key)


def encrypt_secret(master_key: bytes, tenant_id: str, credential_name: str,
                   provider: str, plaintext: str, key_version: int = 1) -> EncryptedCredential:
    """Encrypt a credential secret with AES-GCM.
    
    Returns encrypted blob only — never stores or returns plaintext.
    """
    if not isinstance(plaintext, str) or not plaintext:
        raise VaultError('secret must be non-empty string')
    
    key = _derive_key(master_key, tenant_id, key_version)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    
    # Associated data binds credential to tenant/name/provider/version
    ad = f'{tenant_id}:{credential_name}:{provider}:{key_version}'.encode()
    
    # AESGCM encrypt returns ciphertext || tag (16 bytes) combined
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext.encode(), ad)
    return EncryptedCredential(
        ciphertext=ciphertext_with_tag,
        nonce=nonce,
        associated_data=ad,
        key_version=key_version,
    )


def decrypt_secret(master_key: bytes, tenant_id: str, credential_name: str,
                   provider: str, encrypted: EncryptedCredential) -> str:
    """Decrypt a credential secret with AES-GCM.
    
    Only for authorized runtime use — never exposed via API.
    """
    key = _derive_key(master_key, tenant_id, encrypted.key_version)
    aesgcm = AESGCM(key)
    
    ad = f'{tenant_id}:{credential_name}:{provider}:{encrypted.key_version}'.encode()
    if encrypted.associated_data != ad:
        raise VaultKeyError('associated data mismatch')
    
    # encrypted.ciphertext already contains ciphertext || tag from encrypt()
    try:
        plaintext = aesgcm.decrypt(encrypted.nonce, encrypted.ciphertext, ad)
    except Exception as e:
        raise VaultKeyError('decryption failed') from e
    return plaintext.decode()


def rotate_key(master_key: bytes, tenant_id: str, credential_name: str,
               provider: str, encrypted: EncryptedCredential,
               new_key_version: int) -> EncryptedCredential:
    """Re-encrypt with new key version.
    
    Requires secure runtime context (HSM) for true key rotation without plaintext exposure.
    This function decrypts and re-encrypts — only for authorized key rotation operations.
    """
    plaintext = decrypt_secret(master_key, tenant_id, credential_name, provider, encrypted)
    return encrypt_secret(master_key, tenant_id, credential_name, provider, plaintext, new_key_version)


def validate_credential_ref(ref: CredentialRef) -> bool:
    """Validate credential reference structure."""
    if not ref.tenant_id or not ref.credential_name or not ref.provider:
        return False
    if ref.status not in ('active', 'expired', 'revoked', 'rotated'):
        return False
    if ref.key_version <= 0:
        return False
    if ref.created_at <= 0 or ref.updated_at <= 0:
        return False
    if ref.expires_at is not None and ref.expires_at <= 0:
        return False
    return True


def vault_schema_sql() -> str:
    """SQL for 017 vault migration (apply after f6c97f3 snapshot_v1)."""
    return '''
-- 017 customer vault (AES-GCM, status, no plaintext)
-- Requires: snapshot_v1 schema from f6c97f3 migration
BEGIN;
CREATE SCHEMA IF NOT EXISTS vault_v1;
REVOKE ALL ON SCHEMA vault_v1 FROM PUBLIC;

CREATE TABLE vault_v1.credential (
    tenant_id snapshot_v1.label REFERENCES snapshot_v1.tenant (tenant_id),
    credential_name snapshot_v1.label NOT NULL,
    provider snapshot_v1.label NOT NULL,
    ciphertext bytea NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    associated_data bytea,
    key_version integer NOT NULL CHECK (key_version > 0),
    status snapshot_v1.label NOT NULL CHECK (status IN ('active','expired','revoked','rotated')),
    created_at bigint NOT NULL CHECK (created_at > 0),
    updated_at bigint NOT NULL CHECK (updated_at > 0),
    expires_at bigint CHECK (expires_at IS NULL OR expires_at > 0),
    PRIMARY KEY (tenant_id, credential_name)
);

-- RLS: tenant isolation
ALTER TABLE vault_v1.credential ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_v1.credential FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON vault_v1.credential
    TO budget_fixture, snapshot_reader
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));

REVOKE ALL ON vault_v1.credential FROM PUBLIC;
GRANT USAGE ON SCHEMA vault_v1 TO budget_fixture, snapshot_reader;
GRANT SELECT (tenant_id, credential_name, provider, key_version, status, created_at, updated_at, expires_at)
    ON vault_v1.credential TO budget_fixture, snapshot_reader;
GRANT INSERT, UPDATE (ciphertext, nonce, associated_data, key_version, status, updated_at, expires_at)
    ON vault_v1.credential TO budget_fixture;

COMMIT;
'''
