# app/crypto/pki.py
"""X.509 validation: signed-by-CA, validity window, CN/SAN."""

import datetime
import os
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID


BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
CERTS_DIR = os.path.join(BASE_DIR, "certs")


def load_cert(path: str) -> x509.Certificate:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def load_private_key(path: str):
    with open(path, "rb") as f:
        return load_pem_private_key(f.read(), password=None)


def load_ca_and_entity(entity_prefix: str) -> Tuple[x509.Certificate, x509.Certificate, any]:
    """
    Load CA cert, entity cert and entity private key.
    entity_prefix: "server" or "client"
    """
    ca_cert = load_cert(os.path.join(CERTS_DIR, "ca_cert.pem"))
    ent_cert = load_cert(os.path.join(CERTS_DIR, f"{entity_prefix}_cert.pem"))
    ent_key = load_private_key(os.path.join(CERTS_DIR, f"{entity_prefix}_key.pem"))
    return ca_cert, ent_cert, ent_key


def verify_cert_chain(cert: x509.Certificate, ca_cert: x509.Certificate) -> None:
    """
    Verify that 'cert' is signed by 'ca_cert', and is within its validity window.
    Raises on failure.
    """
    ca_pub = ca_cert.public_key()
    ca_pub.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )

    now = datetime.datetime.utcnow()
    if now < cert.not_valid_before or now > cert.not_valid_after:
        raise ValueError("Certificate expired or not yet valid")


def verify_cn(cert: x509.Certificate, expected_cn: str) -> None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        raise ValueError("Certificate has no CN")
    cn = attrs[0].value
    if cn != expected_cn:
        raise ValueError(f"CN mismatch: expected {expected_cn}, got {cn}")


def fingerprint_hex(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()
