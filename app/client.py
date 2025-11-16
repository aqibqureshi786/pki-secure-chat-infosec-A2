"""Client skeleton — plain TCP; no TLS. See assignment spec."""
import socket
import json
import os
import hashlib
from dotenv import load_dotenv
from app.common.protocol import *
from app.common.utils import b64e, b64d, now_ms, sha256_hex
from app.crypto.aes import aes_encrypt, aes_decrypt
from app.crypto.dh import (
    generate_dh_keypair, compute_shared_secret, derive_aes_key,
    serialize_dh_public_key, deserialize_dh_public_key, deserialize_dh_parameters
)
from app.crypto.sign import sign_data, verify_signature
from app.crypto.pki import validate_cert, extract_public_key_from_cert, get_cert_cn
from app.storage.transcript import append_message, compute_transcript_hash, create_session_id

load_dotenv()

SERVER_HOST = os.getenv('SERVER_HOST', '127.0.0.1')
SERVER_PORT = int(os.getenv('SERVER_PORT', 5000))


class SecureChatClient:
    def __init__(self):
        self.client_cert_pem = None
        self.client_key_pem = None
        self.ca_cert_pem = None
        self.load_certificates()
        
        self.server_cert_pem = None
        self.server_public_key_pem = None
        self.aes_key = None
        self.session_id = None
        self.seqno = 0
        self.sock = None
        
    def load_certificates(self):
        """Load client certificate, key, and CA certificate."""
        print("Loading certificates...")
        with open('certs/client.crt', 'r') as f:
            self.client_cert_pem = f.read()
        with open('certs/client.key', 'r') as f:
            self.client_key_pem = f.read()
        with open('certs/ca.crt', 'r') as f:
            self.ca_cert_pem = f.read()
        print("✓ Client certificates loaded")
        
    def connect_to_server(self):
        """Establish connection and perform handshake."""
        print(f"\nConnecting to {SERVER_HOST}:{SERVER_PORT}...")
        
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((SERVER_HOST, SERVER_PORT))
        print("✓ Connected to server")
        
        # 1. Send ClientHello
        client_hello = ClientHello(
            version="1.0",
            cert_pem=self.client_cert_pem
        )
        self.sock.sendall(client_hello.model_dump_json().encode())
        print("[>] ClientHello sent")
        
        # 2. Receive ServerHello
        data = self.sock.recv(4096).decode()
        server_hello = ServerHello.model_validate_json(data)
        print(f"[<] ServerHello received: {server_hello.status}")
        
        if server_hello.status != "OK":
            print(f"[!] Server rejected connection: {server_hello.message}")
            return False
        
        self.server_cert_pem = server_hello.cert_pem
        
        # 3. Validate server certificate
        print("[*] Validating server certificate...")
        server_cn = get_cert_cn(self.server_cert_pem)
        validation = validate_cert(self.server_cert_pem, self.ca_cert_pem, server_cn)
        
        if not validation["valid"]:
            print(f"[!] Server certificate validation failed: {validation['message']}")
            return False
        
        print(f"✓ Server certificate valid (CN: {server_cn})")
        self.server_public_key_pem = extract_public_key_from_cert(self.server_cert_pem)
        
        # 4. Perform DH key exchange
        print("[*] Performing DH key exchange...")
        
        # Receive server DH public key and parameters FIRST
        data = self.sock.recv(4096).decode()
        dh_server_msg = DHServerKeyExchange.model_validate_json(data)
        server_dh_public_pem = b64d(dh_server_msg.public_key_b64)
        server_dh_public = deserialize_dh_public_key(server_dh_public_pem)
        print("[<] Server DH public key and params received")
        
        # Deserialize server's parameters
        server_params_pem = b64d(dh_server_msg.p_b64)
        server_params = deserialize_dh_parameters(server_params_pem)
        
        # Generate client DH keypair using server's parameters
        client_dh_private, client_dh_public = generate_dh_keypair(server_params)
        
        # Send client DH public key
        client_dh_public_pem = serialize_dh_public_key(client_dh_public)
        dh_client_msg = DHClientKeyExchange(
            public_key_b64=b64e(client_dh_public_pem)
        )
        self.sock.sendall(dh_client_msg.model_dump_json().encode())
        print("[>] Client DH public key sent")
        
        # Compute shared secret and derive AES key
        shared_secret = compute_shared_secret(client_dh_private, server_dh_public)
        self.aes_key = derive_aes_key(shared_secret)
        print(f"✓ Shared AES key derived: {self.aes_key.hex()[:32]}...")
        
        # Create session ID
        client_cn = get_cert_cn(self.client_cert_pem)
        self.session_id = create_session_id(client_cn, server_cn)
        print(f"✓ Session ID: {self.session_id}")
        
        return True
        
    def register_or_login(self):
        """Handle user registration or login."""
        print("\n" + "="*50)
        choice = input("Choose: (1) Register  (2) Login: ").strip()
        
        if choice == "1":
            # Registration requires email
            email = input("Email: ").strip()
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            
            # Hash password with username as salt (simple for demo)
            password_hash = sha256_hex((password + username).encode())
            
            # Register
            reg_msg = Register(email=email, username=username, password_hash=password_hash)
            self.sock.sendall(reg_msg.model_dump_json().encode())
            print("[>] Register request sent")
        else:
            # Login only needs username and password
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            
            # Hash password with username as salt (simple for demo)
            password_hash = sha256_hex((password + username).encode())
            
            # Login
            login_msg = Login(username=username, password_hash=password_hash)
            self.sock.sendall(login_msg.model_dump_json().encode())
            print("[>] Login request sent")
        
        # Receive response
        data = self.sock.recv(4096).decode()
        auth_resp = AuthResponse.model_validate_json(data)
        print(f"[<] Auth response: {auth_resp.status}")
        
        if auth_resp.status == "OK":
            print(f"✓ {auth_resp.message}")
            return True
        else:
            print(f"✗ Authentication failed: {auth_resp.status}")
            return False
    
    def send_message(self, plaintext: str):
        """Encrypt, sign, and send message."""
        self.seqno += 1
        
        # Encrypt message
        ciphertext = aes_encrypt(self.aes_key, plaintext.encode())
        
        # Get timestamp
        timestamp = now_ms()
        
        # Sign (seqno || timestamp || ciphertext)
        data_to_sign = str(self.seqno).encode() + str(timestamp).encode() + ciphertext
        signature = sign_data(self.client_key_pem, data_to_sign)
        
        # Create and send ChatMessage
        msg = ChatMessage(
            seqno=self.seqno,
            ts=timestamp,
            ciphertext_b64=b64e(ciphertext),
            signature_b64=b64e(signature),
            sender=get_cert_cn(self.client_cert_pem)
        )
        self.sock.sendall(msg.model_dump_json().encode())
        
        # Log to transcript
        append_message(self.session_id, "sent", msg.seqno, msg.ciphertext_b64, msg.signature_b64, msg.sender)
        
        print(f"[>] Message sent (seqno={self.seqno})")
        
    def receive_message(self):
        """Receive, verify, and decrypt message."""
        data = self.sock.recv(8192).decode()
        
        # Check if it's an error
        try:
            error = ErrorResponse.model_validate_json(data)
            print(f"[!] Server error: {error.error} - {error.message}")
            return None
        except:
            pass
        
        # Parse as ChatMessage
        msg = ChatMessage.model_validate_json(data)
        print(f"[<] Response received (seqno={msg.seqno})")
        
        # Verify signature
        ciphertext = b64d(msg.ciphertext_b64)
        signature = b64d(msg.signature_b64)
        data_to_verify = str(msg.seqno).encode() + str(msg.ts).encode() + ciphertext
        
        if not verify_signature(self.server_public_key_pem.decode(), data_to_verify, signature):
            print("[!] SIGNATURE VERIFICATION FAILED!")
            return None
        
        print("✓ Signature verified")
        
        # Decrypt message
        plaintext = aes_decrypt(self.aes_key, ciphertext)
        
        # Log to transcript
        append_message(self.session_id, "received", msg.seqno, msg.ciphertext_b64, msg.signature_b64, msg.sender)
        
        return plaintext.decode()
        
    def chat_loop(self):
        """Interactive chat loop."""
        print("\n" + "="*50)
        print("🔒 Secure chat session started!")
        print("Type your messages (or 'quit' to exit)")
        print("="*50 + "\n")
        
        while True:
            user_input = input("You: ").strip()
            
            if user_input.lower() in ['quit', 'exit', 'q']:
                print("\nExiting chat...")
                # Send disconnect notification to server
                try:
                    disconnect_msg = Disconnect(message="Client disconnecting")
                    self.sock.sendall(disconnect_msg.model_dump_json().encode())
                    print("[>] Disconnect notification sent")
                except:
                    pass
                break
            
            if not user_input:
                continue
            
            try:
                # Send message
                self.send_message(user_input)
                
                # Receive response
                response = self.receive_message()
                if response:
                    print(f"Server: {response}\n")
                    
            except Exception as e:
                print(f"[!] Error: {e}")
                break
        
    def close(self):
        """Close connection and receive session receipt."""
        print("\n[*] Waiting for session receipt...")
        
        try:
            # Set timeout to wait for receipt
            self.sock.settimeout(10.0)
            
            # Receive SessionReceipt
            data = self.sock.recv(4096).decode()
            receipt = SessionReceipt.model_validate_json(data)
            print(f"[<] SessionReceipt received")
            
            # Verify receipt signature
            signature = b64d(receipt.signature_b64)
            if verify_signature(self.server_public_key_pem.decode(), receipt.transcript_hash.encode(), signature):
                print("✓ Receipt signature verified")
                
                # Compute local transcript hash
                local_hash = compute_transcript_hash(self.session_id)
                if local_hash == receipt.transcript_hash:
                    print("✓ Transcript hash matches!")
                else:
                    print(f"[!] WARNING: Transcript hash mismatch!")
                    print(f"    Local:  {local_hash}")
                    print(f"    Server: {receipt.transcript_hash}")
                
                # Save receipt
                receipt_file = f"transcripts/{self.session_id}_receipt.json"
                with open(receipt_file, 'w') as f:
                    f.write(receipt.model_dump_json(indent=2))
                print(f"✓ Receipt saved: {receipt_file}")
            else:
                print("[!] Receipt signature verification failed!")
                
        except socket.timeout:
            print("[!] Timeout waiting for receipt")
        except Exception as e:
            print(f"[!] Error receiving receipt: {e}")
        
        finally:
            if self.sock:
                self.sock.close()
                print("✓ Connection closed")


def main():
    client = SecureChatClient()
    
    try:
        if not client.connect_to_server():
            return
        
        if not client.register_or_login():
            return
        
        client.chat_loop()
        
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        client.close()


if __name__ == "__main__":
    main()
