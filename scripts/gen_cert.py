# scripts/gen_cert.py
"""Issue server/client cert signed by Root CA (SAN=DNSName(CN))."""

import argparse
import os
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
CERTS_DIR = os.path.join(BASE_DIR, "certs")


def load_ca():
    with open(os.path.join(CERTS_DIR, "ca_key.pem"), "rb") as f:
        ca_key = load_pem_private_key(f.read(), password=None)
    with open(os.path.join(CERTS_DIR, "ca_cert.pem"), "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    return ca_key, ca_cert


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cn", required=True, help="Common Name (e.g., securechat-server)"
    )
    parser.add_argument(
        "--out-prefix", required=True, help="File prefix (e.g., server or client)"
    )
    args = parser.parse_args()

    os.makedirs(CERTS_DIR, exist_ok=True)
    ca_key, ca_cert = load_ca()

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChat Entity"),
            x509.NameAttribute(NameOID.COMMON_NAME, args.cn),
        ]
    )

    san = x509.SubjectAlternativeName([x509.DNSName(args.cn)])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(san, critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    key_path = os.path.join(CERTS_DIR, f"{args.out_prefix}_key.pem")
    cert_path = os.path.join(CERTS_DIR, f"{args.out_prefix}_cert.pem")

    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"[+] Issued {key_path}, {cert_path}")


if __name__ == "__main__":
    main()
