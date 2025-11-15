"""Classic DH helpers + Trunc16(SHA256(Ks)) derivation."""
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
import hashlib


def generate_dh_params():
    """
    Generate Diffie-Hellman parameters (p, g).
    
    Returns:
        DHParameters object
    """
    # Generate 2048-bit DH parameters
    parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
    return parameters


def generate_dh_keypair(parameters):
    """
    Generate DH private/public key pair.
    
    Args:
        parameters: DHParameters object
        
    Returns:
        tuple: (private_key, public_key)
    """
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key


def compute_shared_secret(private_key, peer_public_key):
    """
    Compute shared secret from DH exchange.
    
    Args:
        private_key: Own DH private key
        peer_public_key: Peer's DH public key
        
    Returns:
        bytes: Shared secret
    """
    shared_secret = private_key.exchange(peer_public_key)
    return shared_secret


def derive_aes_key(shared_secret: bytes) -> bytes:
    """
    Derive AES-128 key from shared secret: first 16 bytes of SHA-256(shared_secret).
    
    Args:
        shared_secret: DH shared secret
        
    Returns:
        bytes: 16-byte AES key
    """
    hash_digest = hashlib.sha256(shared_secret).digest()
    aes_key = hash_digest[:16]  # Truncate to 128 bits
    return aes_key


def serialize_dh_public_key(public_key) -> bytes:
    """
    Serialize DH public key to PEM format.
    
    Args:
        public_key: DHPublicKey object
        
    Returns:
        bytes: PEM-encoded public key
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem


def deserialize_dh_public_key(pem_bytes: bytes):
    """
    Deserialize DH public key from PEM format.
    
    Args:
        pem_bytes: PEM-encoded public key
        
    Returns:
        DHPublicKey object
    """
    public_key = serialization.load_pem_public_key(pem_bytes, backend=default_backend())
    return public_key


def serialize_dh_parameters(parameters) -> bytes:
    """
    Serialize DH parameters to PEM format.
    
    Args:
        parameters: DHParameters object
        
    Returns:
        bytes: PEM-encoded parameters
    """
    pem = parameters.parameter_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.ParameterFormat.PKCS3
    )
    return pem


def deserialize_dh_parameters(pem_bytes: bytes):
    """
    Deserialize DH parameters from PEM format.
    
    Args:
        pem_bytes: PEM-encoded parameters
        
    Returns:
        DHParameters object
    """
    parameters = serialization.load_pem_parameters(pem_bytes, backend=default_backend())
    return parameters

