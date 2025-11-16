"""
Test 4: Replay Attack Detection (REPLAY)
Demonstrates that replay attacks are prevented using sequence numbers.
"""
import socket
from app.common.protocol import *
from app.common.utils import b64e, b64d, sha256_hex
from app.crypto.aes import aes_encrypt
from app.crypto.dh import *
from app.crypto.sign import sign_data
from app.crypto.pki import *

print("="*60)
print("🧪 Test 4: Replay Attack Detection (REPLAY)")
print("="*60)

# Load certificates
with open('certs/client.crt', 'r') as f:
    client_cert_pem = f.read()
with open('certs/client.key', 'r') as f:
    client_key_pem = f.read()
with open('certs/ca.crt', 'r') as f:
    ca_cert_pem = f.read()

# Connect and handshake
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
email = "replay@test.com"
username = "replaytest"
password = "test123"
password_hash = sha256_hex((password + username).encode())
register_msg = Register(email=email, username=username, password_hash=password_hash)
sock.sendall(register_msg.model_dump_json().encode())
data = sock.recv(4096).decode()
print(f"✓ Authenticated")

# Send first message (seqno=1)
print("\n[*] Sending message #1 (seqno=1)...")
seqno = 1
plaintext = "First message"
ciphertext = aes_encrypt(aes_key, plaintext.encode())
import time
timestamp = int(time.time() * 1000)
data_to_sign = str(seqno).encode() + str(timestamp).encode() + ciphertext
signature = sign_data(client_key_pem, data_to_sign)

msg1 = ChatMessage(
    seqno=seqno,
    ts=timestamp,
    ciphertext_b64=b64e(ciphertext),
    signature_b64=b64e(signature),
    sender=get_cert_cn(client_cert_pem)
)
msg1_json = msg1.model_dump_json()
sock.sendall(msg1_json.encode())
print(f"    Sent: '{plaintext}'")

# Receive response (seqno=2)
data = sock.recv(8192).decode()
response1 = ChatMessage.model_validate_json(data)
print(f"    Server response received (seqno={response1.seqno})")

# REPLAY ATTACK: Send the same message again (seqno=1)
print("\n[!] REPLAY ATTACK: Resending message #1 (seqno=1)...")
print(f"    This is a captured message from earlier in the session")
sock.sendall(msg1_json.encode())

# Receive response
print("\n[*] Waiting for server response...")
data = sock.recv(8192).decode()

try:
    error = ErrorResponse.model_validate_json(data)
    print(f"\n{'='*60}")
    print(f"✅ SUCCESS: Server detected replay attack!")
    print(f"{'='*60}")
    print(f"  Error Code: {error.error}")
    print(f"  Message: {error.message}")
    print(f"\n  This proves:")
    print(f"  - Sequence numbers are enforced")
    print(f"  - Old messages cannot be replayed")
    print(f"  - Replay attacks are prevented")
except:
    print(f"\n❌ FAILED: Server did not detect replay!")
    print(f"  Response: {data[:200]}")

sock.close()
print(f"\n{'='*60}")
