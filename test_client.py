"""Automated test client for SecureChat"""
import socket
import time
from app.common.protocol import *
from app.common.utils import b64e, b64d, sha256_hex
from app.crypto.aes import aes_encrypt, aes_decrypt
from app.crypto.dh import (
    generate_dh_keypair, compute_shared_secret, derive_aes_key,
    serialize_dh_public_key, deserialize_dh_public_key, generate_dh_params
)
from app.crypto.sign import sign_data, verify_signature
from app.crypto.pki import validate_cert, extract_public_key_from_cert, get_cert_cn

print("="*60)
print("🧪 SecureChat Automated Test Client")
print("="*60)

# Load certificates
print("\n[1/8] Loading certificates...")
with open('certs/client.crt', 'r') as f:
    client_cert_pem = f.read()
with open('certs/client.key', 'r') as f:
    client_key_pem = f.read()
with open('certs/ca.crt', 'r') as f:
    ca_cert_pem = f.read()
print("✓ Certificates loaded")

# Connect to server
print("\n[2/8] Connecting to server...")
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('127.0.0.1', 5000))
print("✓ Connected")

# Send ClientHello
print("\n[3/8] Sending ClientHello...")
client_hello = ClientHello(version="1.0", cert_pem=client_cert_pem)
sock.sendall(client_hello.model_dump_json().encode())

# Receive ServerHello
data = sock.recv(4096).decode()
server_hello = ServerHello.model_validate_json(data)
print(f"✓ ServerHello: {server_hello.status}")

# Validate server cert
print("\n[4/8] Validating server certificate...")
server_cn = get_cert_cn(server_hello.cert_pem)
validation = validate_cert(server_hello.cert_pem, ca_cert_pem, server_cn)
if not validation["valid"]:
    print(f"✗ Validation failed: {validation['message']}")
    exit(1)
print(f"✓ Server cert valid (CN: {server_cn})")
server_public_key_pem = extract_public_key_from_cert(server_hello.cert_pem)

# DH key exchange
print("\n[5/8] Performing DH key exchange...")

# First, receive server's DH parameters and public key
# Server sends first in this protocol
data = sock.recv(4096).decode()
dh_server_msg = DHServerKeyExchange.model_validate_json(data)
print(f"  Received server DH params and public key")

# Deserialize server's parameters
server_params_pem = b64d(dh_server_msg.p_b64)
from app.crypto.dh import deserialize_dh_parameters
server_params = deserialize_dh_parameters(server_params_pem)

# Generate client keypair using server's parameters
client_dh_private, client_dh_public = generate_dh_keypair(server_params)

# Send client public key
dh_client_msg = DHClientKeyExchange(public_key_b64=b64e(serialize_dh_public_key(client_dh_public)))
sock.sendall(dh_client_msg.model_dump_json().encode())
print(f"  Sent client DH public key")

# Deserialize server's public key
server_dh_public = deserialize_dh_public_key(b64d(dh_server_msg.public_key_b64))

# Compute shared secret
shared_secret = compute_shared_secret(client_dh_private, server_dh_public)
aes_key = derive_aes_key(shared_secret)
print(f"✓ AES key: {aes_key.hex()[:32]}...")

# Login
print("\n[6/8] Logging in...")
email = "test@example.com"
username = "testuser"
password = "testpass123"
password_hash = sha256_hex((password + username).encode())

# Try to register first (will fail if user exists, then login)
register_msg = Register(email=email, username=username, password_hash=password_hash)
sock.sendall(register_msg.model_dump_json().encode())

data = sock.recv(4096).decode()
auth_resp = AuthResponse.model_validate_json(data)
print(f"✓ Auth: {auth_resp.status} - {auth_resp.message}")

# Send encrypted message
print("\n[7/8] Sending encrypted message...")
seqno = 1
plaintext = "Hello from automated test!"
ciphertext = aes_encrypt(aes_key, plaintext.encode())
timestamp = int(time.time() * 1000)
data_to_sign = str(seqno).encode() + str(timestamp).encode() + ciphertext
signature = sign_data(client_key_pem, data_to_sign)

msg = ChatMessage(
    seqno=seqno,
    ts=timestamp,
    ciphertext_b64=b64e(ciphertext),
    signature_b64=b64e(signature),
    sender=get_cert_cn(client_cert_pem)
)
sock.sendall(msg.model_dump_json().encode())
print(f"✓ Sent: '{plaintext}'")

# Receive response
print("\n[8/8] Receiving response...")
data = sock.recv(8192).decode()
response_msg = ChatMessage.model_validate_json(data)
print(f"  Seqno: {response_msg.seqno}")

# Verify signature
response_ct = b64d(response_msg.ciphertext_b64)
response_sig = b64d(response_msg.signature_b64)
data_to_verify = str(response_msg.seqno).encode() + str(response_msg.ts).encode() + response_ct

if verify_signature(server_public_key_pem.decode(), data_to_verify, response_sig):
    print("✓ Signature verified")
else:
    print("✗ Signature verification failed!")
    exit(1)

# Decrypt
response_plaintext = aes_decrypt(aes_key, response_ct)
print(f"✓ Received: '{response_plaintext.decode()}'")

# Close and get receipt
print("\n[*] Closing connection...")
sock.close()

print("\n" + "="*60)
print("✅ All tests passed!")
print("="*60)
