# scripts/gen_ca.py
"""Create Root CA (RSA + self-signed X.509) using cryptography."""

import os
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
CERTS_DIR = os.path.join(BASE_DIR, "certs")


def main():
    os.makedirs(CERTS_DIR, exist_ok=True)

    # 2048-bit RSA key for CA
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChat CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "SecureChat-Root-CA"),
        ]
    )

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))  # ~10 years
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    # Save CA private key
    with open(os.path.join(CERTS_DIR, "ca_key.pem"), "wb") as f:
        f.write(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # Save CA certificate
    with open(os.path.join(CERTS_DIR, "ca_cert.pem"), "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    print("[+] Root CA generated: certs/ca_key.pem, certs/ca_cert.pem")


if __name__ == "__main__":
    main()
