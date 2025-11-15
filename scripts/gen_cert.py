"""Issue server/client cert signed by Root CA (SAN=DNSName(CN))."""
import argparse
import os
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def generate_cert(common_name: str, output_prefix: str, ca_dir: str = "certs"):
    """
    Generate server/client certificate signed by Root CA.
    
    Args:
        common_name: Common Name for certificate (e.g., "server.local")
        output_prefix: Output file prefix (e.g., "certs/server" -> server.key, server.crt)
        ca_dir: Directory containing CA cert and key
    """
    # Load CA certificate and key
    ca_cert_path = os.path.join(ca_dir, "ca.crt")
    ca_key_path = os.path.join(ca_dir, "ca.key")
    
    if not os.path.exists(ca_cert_path) or not os.path.exists(ca_key_path):
        print(f"Error: CA certificate or key not found in {ca_dir}")
        print(f"Please run gen_ca.py first to generate Root CA")
        return
    
    print(f"Loading CA from {ca_dir}...")
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
    
    with open(ca_key_path, "rb") as f:
        ca_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )
    
    print(f"Generating certificate for: {common_name}")
    
    # Generate RSA private key for entity
    print("  Generating RSA 2048-bit private key...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Create subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Sindh"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Karachi"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # Build certificate
    print("  Creating certificate...")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))  # 1 year
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(common_name),
            ]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256(), backend=default_backend())
    )
    
    # Ensure output directory exists
    output_dir = os.path.dirname(output_prefix)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir, exist_ok=True)
    
    # Save private key
    key_path = f"{output_prefix}.key"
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
    cert_path = f"{output_prefix}.crt"
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  ✓ Certificate saved: {cert_path}")
    
    print(f"\n✓ Certificate created successfully!")
    print(f"  Subject: {common_name}")
    print(f"  Issuer: {ca_cert.subject.rfc4514_string()}")
    print(f"  Valid: {cert.not_valid_before_utc} to {cert.not_valid_after_utc}")
    print(f"  Serial: {cert.serial_number}")


def main():
    parser = argparse.ArgumentParser(description="Generate entity certificate signed by Root CA")
    parser.add_argument(
        "--cn",
        type=str,
        required=True,
        help="Common Name (e.g., server.local, client.local)"
    )
    parser.add_argument(
        "--out",
        type=str,
        required=True,
        help="Output file prefix (e.g., certs/server)"
    )
    parser.add_argument(
        "--ca-dir",
        type=str,
        default="certs",
        help="Directory containing CA cert and key (default: certs)"
    )
    
    args = parser.parse_args()
    generate_cert(args.cn, args.out, args.ca_dir)


if __name__ == "__main__":
    main()

