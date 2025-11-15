"""Create Root CA (RSA + self-signed X.509) using cryptography."""
import argparse
import os
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def generate_ca(ca_name: str, output_dir: str = "certs"):
    """
    Generate Root CA certificate and private key.
    
    Args:
        ca_name: Common Name for CA
        output_dir: Directory to save cert and key files
    """
    # Ensure output directory exists
    os.makedirs(output_dir, exist_ok=True)
    
    print(f"Generating Root CA: {ca_name}")
    
    # Generate RSA private key (2048-bit)
    print("  Generating RSA 2048-bit private key...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Create subject and issuer (same for self-signed)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Sindh"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Karachi"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU"),
        x509.NameAttribute(NameOID.COMMON_NAME, ca_name),
    ])
    
    # Build certificate
    print("  Creating self-signed certificate...")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650))  # 10 years
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256(), backend=default_backend())
    )
    
    # Save private key
    key_path = os.path.join(output_dir, "ca.key")
    with open(key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )
    print(f"  ✓ Private key saved: {key_path}")
    
    # Save certificate
    cert_path = os.path.join(output_dir, "ca.crt")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  ✓ Certificate saved: {cert_path}")
    
    print(f"\n✓ Root CA created successfully!")
    print(f"  Subject: {ca_name}")
    print(f"  Valid: {cert.not_valid_before_utc} to {cert.not_valid_after_utc}")
    print(f"  Serial: {cert.serial_number}")


def main():
    parser = argparse.ArgumentParser(description="Generate Root CA certificate")
    parser.add_argument(
        "--name",
        type=str,
        default="FAST-NU Root CA",
        help="Common Name for CA (default: FAST-NU Root CA)"
    )
    parser.add_argument(
        "--output",
        type=str,
        default="certs",
        help="Output directory (default: certs)"
    )
    
    args = parser.parse_args()
    generate_ca(args.name, args.output)


if __name__ == "__main__":
    main()

