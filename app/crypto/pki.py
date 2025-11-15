"""X.509 validation: signed-by-CA, validity window, CN/SAN."""
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from datetime import datetime, timezone
from typing import Dict


def validate_cert(cert_pem: str, ca_cert_pem: str, expected_cn: str) -> Dict[str, any]:
    """
    Validate X.509 certificate against CA and expected CN.
    
    Checks:
    1. Certificate is signed by CA
    2. Certificate is within validity window
    3. Common Name (CN) matches expected value
    
    Args:
        cert_pem: PEM-encoded certificate to validate
        ca_cert_pem: PEM-encoded CA certificate
        expected_cn: Expected Common Name
        
    Returns:
        dict: {"valid": bool, "error": str or None, "message": str or None}
    """
    try:
        # Load certificates
        cert = x509.load_pem_x509_certificate(
            cert_pem.encode() if isinstance(cert_pem, str) else cert_pem,
            default_backend()
        )
        ca_cert = x509.load_pem_x509_certificate(
            ca_cert_pem.encode() if isinstance(ca_cert_pem, str) else ca_cert_pem,
            default_backend()
        )
        
        # Check 1: Verify signature (signed by CA)
        try:
            ca_public_key = ca_cert.public_key()
            # Verify the certificate was signed by the CA
            ca_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                cert.signature_algorithm_parameters if hasattr(cert, 'signature_algorithm_parameters') else None,
                cert.signature_hash_algorithm
            )
        except Exception as e:
            return {
                "valid": False,
                "error": "BAD_CERT",
                "message": f"Certificate not signed by CA: {str(e)}"
            }
        
        # Check 2: Validity window
        now = datetime.now(timezone.utc)
        if now < cert.not_valid_before_utc:
            return {
                "valid": False,
                "error": "BAD_CERT",
                "message": f"Certificate not yet valid (valid from {cert.not_valid_before_utc})"
            }
        if now > cert.not_valid_after_utc:
            return {
                "valid": False,
                "error": "BAD_CERT",
                "message": f"Certificate expired (valid until {cert.not_valid_after_utc})"
            }
        
        # Check 3: Common Name (CN) matches
        subject_cn = None
        for attribute in cert.subject:
            if attribute.oid == x509.NameOID.COMMON_NAME:
                subject_cn = attribute.value
                break
        
        if subject_cn != expected_cn:
            return {
                "valid": False,
                "error": "BAD_CERT",
                "message": f"CN mismatch: expected '{expected_cn}', got '{subject_cn}'"
            }
        
        # All checks passed
        return {
            "valid": True,
            "error": None,
            "message": "Certificate valid"
        }
        
    except Exception as e:
        return {
            "valid": False,
            "error": "BAD_CERT",
            "message": f"Certificate validation error: {str(e)}"
        }


def extract_public_key_from_cert(cert_pem: str) -> bytes:
    """
    Extract public key from X.509 certificate.
    
    Args:
        cert_pem: PEM-encoded certificate
        
    Returns:
        bytes: PEM-encoded public key
    """
    from cryptography.hazmat.primitives import serialization
    
    cert = x509.load_pem_x509_certificate(
        cert_pem.encode() if isinstance(cert_pem, str) else cert_pem,
        default_backend()
    )
    
    public_key = cert.public_key()
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    return public_key_pem


def get_cert_cn(cert_pem: str) -> str:
    """
    Extract Common Name from certificate.
    
    Args:
        cert_pem: PEM-encoded certificate
        
    Returns:
        str: Common Name
    """
    cert = x509.load_pem_x509_certificate(
        cert_pem.encode() if isinstance(cert_pem, str) else cert_pem,
        default_backend()
    )
    
    for attribute in cert.subject:
        if attribute.oid == x509.NameOID.COMMON_NAME:
            return attribute.value
    
    return None

