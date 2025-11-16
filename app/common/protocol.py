"""Pydantic models: hello, server_hello, register, login, dh_client, dh_server, msg, receipt."""
from pydantic import BaseModel, Field
from typing import Optional


class ClientHello(BaseModel):
    """Client initiates connection with version and certificate."""
    version: str = "1.0"
    cert_pem: str


class ServerHello(BaseModel):
    """Server responds with status and its certificate."""
    status: str  # "OK" or error code like "BAD_CERT"
    cert_pem: Optional[str] = None
    message: Optional[str] = None


class Register(BaseModel):
    """User registration request."""
    email: str
    username: str
    password_hash: str  # SHA-256(password + salt) as hex


class Login(BaseModel):
    """User login request."""
    username: str
    password_hash: str  # SHA-256(password + salt) as hex


class DHClientKeyExchange(BaseModel):
    """Client sends DH public key."""
    public_key_b64: str


class DHServerKeyExchange(BaseModel):
    """Server sends DH public key and parameters."""
    public_key_b64: str
    p_b64: str  # DH prime modulus
    g_b64: str  # DH generator


class ChatMessage(BaseModel):
    """Encrypted and signed chat message."""
    seqno: int = Field(ge=1)  # Sequence number (>= 1)
    ts: int  # Timestamp in milliseconds since epoch
    ciphertext_b64: str  # AES-encrypted message
    signature_b64: str  # RSA signature of (seqno || ts || ciphertext)
    sender: str  # Common name from certificate


class SessionReceipt(BaseModel):
    """Signed session transcript receipt for non-repudiation."""
    session_id: str
    transcript_hash: str  # SHA-256 of entire transcript
    signature_b64: str  # Server's RSA signature
    timestamp: int  # Milliseconds since epoch


class AuthResponse(BaseModel):
    """Response to Register/Login."""
    status: str  # "OK", "AUTH_FAIL", "USER_EXISTS"
    message: Optional[str] = None


class ErrorResponse(BaseModel):
    """Generic error response."""
    error: str  # Error code: "BAD_CERT", "SIG_FAIL", "REPLAY"
    message: str


class Disconnect(BaseModel):
    """Client disconnect notification."""
    message: str = "Client disconnecting"

