"""RSA PKCS#1 v1.5 SHA-256 sign/verify."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


def sign_data(private_key_pem: str, data: bytes) -> bytes:
    """
    Sign data using RSA PKCS#1 v1.5 with SHA-256.
    
    Args:
        private_key_pem: PEM-encoded RSA private key
        data: Data to sign
        
    Returns:
        bytes: Signature
    """
    # Load private key
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode() if isinstance(private_key_pem, str) else private_key_pem,
        password=None,
        backend=default_backend()
    )
    
    # Sign with PKCS#1 v1.5 padding and SHA-256
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    return signature


def verify_signature(public_key_pem: str, data: bytes, signature: bytes) -> bool:
    """
    Verify RSA signature using PKCS#1 v1.5 with SHA-256.
    
    Args:
        public_key_pem: PEM-encoded RSA public key
        data: Original data
        signature: Signature to verify
        
    Returns:
        bool: True if signature is valid, False otherwise
    """
    try:
        # Load public key
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem,
            backend=default_backend()
        )
        
        # Verify signature
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        
        return True
    except Exception:
        return False


def generate_rsa_keypair(key_size: int = 2048):
    """
    Generate RSA key pair.
    
    Args:
        key_size: Key size in bits (default 2048)
        
    Returns:
        tuple: (private_key, public_key)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key) -> bytes:
    """
    Serialize RSA private key to PEM format.
    
    Args:
        private_key: RSA private key object
        
    Returns:
        bytes: PEM-encoded private key
    """
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return pem


def serialize_public_key(public_key) -> bytes:
    """
    Serialize RSA public key to PEM format.
    
    Args:
        public_key: RSA public key object
        
    Returns:
        bytes: PEM-encoded public key
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem

