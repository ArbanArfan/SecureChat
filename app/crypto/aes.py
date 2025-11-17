# app/crypto/aes.py
"""AES-128(ECB)+PKCS#7 helpers (use library)."""

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


BLOCK_SIZE = 16  # AES block / PKCS#7 block size


def _pad(data: bytes) -> bytes:
    padder = padding.PKCS7(BLOCK_SIZE * 8).padder()
    return padder.update(data) + padder.finalize()


def _unpad(padded: bytes) -> bytes:
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def aes128_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    AES-128 ECB with PKCS#7 padding.
    key must be exactly 16 bytes.
    """
    if len(key) != 16:
        raise ValueError("AES-128 requires 16-byte key")
    padded = _pad(plaintext)
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return ct


def aes128_ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 requires 16-byte key")
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    return _unpad(padded)
