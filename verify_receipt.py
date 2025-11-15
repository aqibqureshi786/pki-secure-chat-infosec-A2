"""
Test 5: Non-Repudiation - Verify SessionReceipt
Verifies that session receipts can be validated offline to prove non-repudiation.
"""
import json
import os
import glob
from app.crypto.sign import verify_signature
from app.crypto.pki import extract_public_key_from_cert
from app.common.utils import b64d, sha256_hex

print("="*60)
print("🧪 Test 5: Non-Repudiation (SessionReceipt Verification)")
print("="*60)

# Find most recent receipt
print("\n[*] Looking for session receipts...")
receipt_files = glob.glob("transcripts/*_receipt.json")

if not receipt_files:
    print("\n❌ No receipt files found!")
    print("   Please run a client session first:")
    print("   python -m app.client")
    exit(1)

# Use most recent
receipt_file = sorted(receipt_files)[-1]
print(f"✓ Found receipt: {receipt_file}")

# Load receipt
with open(receipt_file, 'r') as f:
    receipt_data = json.load(f)

print(f"\nReceipt Details:")
print(f"  Session ID: {receipt_data['session_id']}")
print(f"  Timestamp: {receipt_data['timestamp']}")
print(f"  Transcript Hash: {receipt_data['transcript_hash'][:32]}...")
print(f"  Signature: {receipt_data['signature_b64'][:32]}...")

# Load server's public key from certificate
print(f"\n[*] Loading server's public key...")
with open('certs/server.crt', 'r') as f:
    server_cert = f.read()

server_pubkey = extract_public_key_from_cert(server_cert)
print(f"✓ Server public key loaded")

# Verify signature
print(f"\n[*] Verifying receipt signature...")
signature = b64d(receipt_data['signature_b64'])
transcript_hash = receipt_data['transcript_hash']

is_valid = verify_signature(
    server_pubkey.decode(),
    transcript_hash.encode(),
    signature
)

if is_valid:
    print(f"{'='*60}")
    print(f"✅ SIGNATURE VALID!")
    print(f"{'='*60}")
else:
    print(f"{'='*60}")
    print(f"❌ SIGNATURE INVALID!")
    print(f"{'='*60}")
    exit(1)

# Verify transcript hash
print(f"\n[*] Verifying transcript hash...")
transcript_file = receipt_file.replace('_receipt.json', '.log')

if not os.path.exists(transcript_file):
    print(f"❌ Transcript file not found: {transcript_file}")
    exit(1)

with open(transcript_file, 'rb') as f:
    actual_hash = sha256_hex(f.read())

print(f"  Expected hash: {transcript_hash}")
print(f"  Computed hash: {actual_hash}")

if actual_hash == transcript_hash:
    print(f"\n{'='*60}")
    print(f"✅ TRANSCRIPT HASH MATCHES!")
    print(f"{'='*60}")
else:
    print(f"\n{'='*60}")
    print(f"❌ TRANSCRIPT HASH MISMATCH!")
    print(f"{'='*60}")
    exit(1)

# Summary
print(f"\n📋 Non-Repudiation Summary:")
print(f"{'='*60}")
print(f"  ✅ Server's signature on receipt is valid")
print(f"  ✅ Transcript hash matches actual transcript")
print(f"  ✅ Server cannot deny this session occurred")
print(f"  ✅ Transcript contents cannot be modified")
print(f"\n  This proves:")
print(f"  - Server signed the transcript hash with its private key")
print(f"  - Anyone with server's public key can verify the signature")
print(f"  - Transcript integrity is cryptographically guaranteed")
print(f"  - Server is accountable for this session")
print(f"{'='*60}\n")
