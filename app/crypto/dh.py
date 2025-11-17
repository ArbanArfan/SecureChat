# app/crypto/dh.py
"""Classic DH helpers + Trunc16(SHA256(Ks)) derivation."""

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes


@dataclass
class DHParams:
    p: int
    g: int


@dataclass
class DHKeyPair:
    params: DHParams
    priv: int
    pub: int


def default_dh_params() -> DHParams:
    """
    Use a fixed, large group. For demo: 2048-bit MODP-like params (not for production).
    """
    p = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A63A36210000000000090563",
        16,
    )
    g = 2
    return DHParams(p=p, g=g)


def dh_generate_keypair(params: DHParams) -> DHKeyPair:
    priv = int.from_bytes(os.urandom(32), "big")  # 256-bit exponent
    pub = pow(params.g, priv, params.p)
    return DHKeyPair(params=params, priv=priv, pub=pub)


def dh_compute_shared(params: DHParams, priv: int, peer_pub: int) -> bytes:
    """
    Compute Ks = peer_pub^priv mod p then return big-endian bytes.
    """
    Ks_int = pow(peer_pub, priv, params.p)
    return Ks_int.to_bytes((Ks_int.bit_length() + 7) // 8, "big")


def derive_aes_key(Ks_bytes: bytes) -> bytes:
    """
    K = Trunc16(SHA256(big-endian(Ks)))
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(Ks_bytes)
    full = digest.finalize()
    return full[:16]
