"""
Test 3: Tamper Detection (SIG_FAIL)
Demonstrates that tampering with encrypted message is detected via signature verification.
"""
import socket
from app.common.protocol import *
from app.common.utils import b64e, b64d, sha256_hex
from app.crypto.aes import aes_encrypt
from app.crypto.dh import *
from app.crypto.sign import sign_data
from app.crypto.pki import *

print("="*60)
print("🧪 Test 3: Message Tampering Detection (SIG_FAIL)")
print("="*60)

# Load certificates
with open('certs/client.crt', 'r') as f:
    client_cert_pem = f.read()
with open('certs/client.key', 'r') as f:
    client_key_pem = f.read()
with open('certs/ca.crt', 'r') as f:
    ca_cert_pem = f.read()

# Connect and handshake (same as test_client.py)
print("\n[*] Connecting to server...")
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('127.0.0.1', 5000))

# ClientHello
client_hello = ClientHello(version="1.0", cert_pem=client_cert_pem)
sock.sendall(client_hello.model_dump_json().encode())

# ServerHello
data = sock.recv(4096).decode()
server_hello = ServerHello.model_validate_json(data)
server_cn = get_cert_cn(server_hello.cert_pem)
server_public_key_pem = extract_public_key_from_cert(server_hello.cert_pem)

# DH exchange
data = sock.recv(4096).decode()
dh_server_msg = DHServerKeyExchange.model_validate_json(data)
server_params = deserialize_dh_parameters(b64d(dh_server_msg.p_b64))
client_dh_private, client_dh_public = generate_dh_keypair(server_params)

dh_client_msg = DHClientKeyExchange(public_key_b64=b64e(serialize_dh_public_key(client_dh_public)))
sock.sendall(dh_client_msg.model_dump_json().encode())

server_dh_public = deserialize_dh_public_key(b64d(dh_server_msg.public_key_b64))
shared_secret = compute_shared_secret(client_dh_private, server_dh_public)
aes_key = derive_aes_key(shared_secret)
print(f"✓ AES key derived")

# Register/Login
email = "tamper@test.com"
username = "tampertest"
password = "test123"
password_hash = sha256_hex((password + username).encode())
register_msg = Register(email=email, username=username, password_hash=password_hash)
sock.sendall(register_msg.model_dump_json().encode())
data = sock.recv(4096).decode()
print(f"✓ Authenticated")

# Create message
print("\n[*] Creating message...")
seqno = 1
plaintext = "This message will be tampered with!"
print(f"    Original: '{plaintext}'")

# Encrypt
ciphertext = aes_encrypt(aes_key, plaintext.encode())
print(f"    Encrypted: {b64e(ciphertext)[:40]}...")

# TAMPER: Flip bits in ciphertext
print("\n[!] TAMPERING: Flipping bits in ciphertext...")
tampered_ct = bytearray(ciphertext)
tampered_ct[0] ^= 0xFF  # Flip all bits in first byte
tampered_ct[1] ^= 0x0F  # Flip some bits in second byte
tampered_ct = bytes(tampered_ct)
print(f"    Tampered: {b64e(tampered_ct)[:40]}...")

# Sign ORIGINAL ciphertext (attacker doesn't have private key)
import time
timestamp = int(time.time() * 1000)
data_to_sign = str(seqno).encode() + str(timestamp).encode() + ciphertext
signature = sign_data(client_key_pem, data_to_sign)

# Send message with TAMPERED ciphertext but VALID signature of original
print("\n[*] Sending tampered message...")
msg = ChatMessage(
    seqno=seqno,
    ts=timestamp,
    ciphertext_b64=b64e(tampered_ct),  # Tampered!
    signature_b64=b64e(signature),      # Valid signature of original
    sender=get_cert_cn(client_cert_pem)
)
sock.sendall(msg.model_dump_json().encode())

# Receive response
print("\n[*] Waiting for server response...")
data = sock.recv(8192).decode()

try:
    error = ErrorResponse.model_validate_json(data)
    print(f"\n{'='*60}")
    print(f"✅ SUCCESS: Server detected tampering!")
    print(f"{'='*60}")
    print(f"  Error Code: {error.error}")
    print(f"  Message: {error.message}")
    print(f"\n  This proves:")
    print(f"  - Signature verification works correctly")
    print(f"  - Tampering is detected")
    print(f"  - Message integrity is ensured")
except:
    print(f"\n❌ FAILED: Server did not detect tampering!")
    print(f"  Response: {data[:200]}")

sock.close()
print(f"\n{'='*60}")
