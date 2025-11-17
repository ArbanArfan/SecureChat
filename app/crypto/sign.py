# app/crypto/sign.py
"""RSA PKCS#1 v1.5 SHA-256 sign/verify."""

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes


def rsa_sign_sha256(priv_key: rsa.RSAPrivateKey, digest: bytes) -> bytes:
    """
    Sign a SHA-256 digest with RSA PKCS#1 v1.5.
    'digest' must already be SHA-256 of the message.
    """
    return priv_key.sign(
        digest,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def rsa_verify_sha256(pub_key, digest: bytes, signature: bytes) -> bool:
    try:
        pub_key.verify(
            signature,
            digest,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
