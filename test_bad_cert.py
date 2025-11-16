"""
Test 2: Invalid Certificate Rejection (BAD_CERT)
Demonstrates that server rejects invalid, self-signed, or expired certificates.
"""
import socket
import subprocess
import os
import sys
from datetime import datetime, timedelta, timezone
from app.common.protocol import ClientHello, ServerHello

print("="*60)
print("🧪 Test 2: Invalid Certificate Rejection (BAD_CERT)")
print("="*60)

def create_self_signed_cert():
    """Create a self-signed certificate (not signed by CA)."""
    print("\n[*] Generating self-signed certificate (NOT signed by CA)...")
    
    # Use Python cryptography library instead of openssl command
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Create self-signed certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BadActor Corp"),
        x509.NameAttribute(NameOID.COMMON_NAME, "bad.local"),
    ])
    
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .sign(private_key, hashes.SHA256(), backend=default_backend())
    )
    
    # Save certificate and key
    os.makedirs('certs/bad', exist_ok=True)
    
    with open('certs/bad/self_signed.key', 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    with open('certs/bad/self_signed.crt', 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print("  ✓ Self-signed certificate created: certs/bad/self_signed.crt")
    return 'certs/bad/self_signed.crt'

def create_expired_cert():
    """Create an expired certificate."""
    print("\n[*] Generating expired certificate...")
    
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Load CA certificate and key
    with open('certs/ca.crt', 'rb') as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
    
    with open('certs/ca.key', 'rb') as f:
        ca_key = serialization.load_pem_private_key(
            f.read(), password=None, backend=default_backend()
        )
    
    # Create certificate that expired 1 year ago
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU"),
        x509.NameAttribute(NameOID.COMMON_NAME, "expired.local"),
    ])
    
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=730))  # 2 years ago
        .not_valid_after(datetime.now(timezone.utc) - timedelta(days=365))   # Expired 1 year ago
        .sign(ca_key, hashes.SHA256(), backend=default_backend())
    )
    
    # Save certificate and key
    with open('certs/bad/expired.key', 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    with open('certs/bad/expired.crt', 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print("  ✓ Expired certificate created: certs/bad/expired.crt")
    print(f"    Valid from: {cert.not_valid_before_utc}")
    print(f"    Valid until: {cert.not_valid_after_utc}")
    return 'certs/bad/expired.crt'

def test_invalid_cert(cert_path, cert_type):
    """Test connecting with invalid certificate."""
    print(f"\n[*] Testing {cert_type} certificate...")
    print(f"    Certificate: {cert_path}")
    
    try:
        # Load invalid certificate
        with open(cert_path, 'r') as f:
            bad_cert_pem = f.read()
        
        # Connect to server
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(('127.0.0.1', 5000))
        print("  ✓ Connected to server")
        
        # Send ClientHello with bad certificate
        client_hello = ClientHello(version="1.0", cert_pem=bad_cert_pem)
        sock.sendall(client_hello.model_dump_json().encode())
        print("  ✓ Sent ClientHello with invalid certificate")
        
        # Receive ServerHello
        data = sock.recv(4096).decode()
        server_hello = ServerHello.model_validate_json(data)
        print(f"  ✓ Received ServerHello")
        
        # Check if server rejected the certificate
        if server_hello.status == "BAD_CERT":
            print(f"\n{'='*60}")
            print(f"✅ SUCCESS: Server rejected {cert_type} certificate!")
            print(f"{'='*60}")
            print(f"  Status: {server_hello.status}")
            print(f"  Message: {server_hello.message}")
            print(f"\n  This proves:")
            print(f"  - Certificate validation is working")
            print(f"  - {cert_type.capitalize()} certificates are rejected")
            print(f"  - Only CA-signed, valid certificates accepted")
            return True
        else:
            print(f"\n{'='*60}")
            print(f"❌ FAILED: Server accepted {cert_type} certificate!")
            print(f"{'='*60}")
            print(f"  Status: {server_hello.status}")
            return False
        
    except Exception as e:
        print(f"\n❌ Error during test: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        try:
            sock.close()
        except:
            pass

def main():
    print("\nThis test demonstrates certificate validation by:")
    print("  1. Creating a self-signed certificate (not signed by CA)")
    print("  2. Creating an expired certificate (signed by CA but expired)")
    print("  3. Attempting to connect with each invalid certificate")
    print("  4. Verifying server rejects them with BAD_CERT error")
    
    input("\nPress Enter to start test (make sure server is running)...")
    
    # Test 1: Self-signed certificate
    self_signed_cert = create_self_signed_cert()
    result1 = test_invalid_cert(self_signed_cert, "self-signed")
    
    print("\n" + "-"*60)
    
    # Test 2: Expired certificate
    expired_cert = create_expired_cert()
    result2 = test_invalid_cert(expired_cert, "expired")
    
    # Summary
    print("\n" + "="*60)
    print("Test Summary:")
    print("="*60)
    print(f"  Self-signed certificate rejection: {'✅ PASS' if result1 else '❌ FAIL'}")
    print(f"  Expired certificate rejection:     {'✅ PASS' if result2 else '❌ FAIL'}")
    
    if result1 and result2:
        print("\n✅ All certificate validation tests passed!")
    else:
        print("\n⚠ Some tests failed - check implementation")
    
    print("\n" + "="*60)

if __name__ == "__main__":
    main()
