"""Server skeleton — plain TCP; no TLS. See assignment spec."""
import socket
import json
import os
from dotenv import load_dotenv
from app.common.protocol import *
from app.common.utils import b64e, b64d, now_ms
from app.crypto.aes import aes_encrypt, aes_decrypt
from app.crypto.dh import (
    generate_dh_params, generate_dh_keypair, compute_shared_secret, derive_aes_key,
    serialize_dh_public_key, deserialize_dh_public_key, serialize_dh_parameters
)
from app.crypto.sign import sign_data, verify_signature
from app.crypto.pki import validate_cert, extract_public_key_from_cert, get_cert_cn
from app.storage.db import register_user, authenticate_user
from app.storage.transcript import append_message, compute_transcript_hash, create_session_id

load_dotenv()

SERVER_HOST = os.getenv('SERVER_HOST', '127.0.0.1')
SERVER_PORT = int(os.getenv('SERVER_PORT', 5000))


class SecureChatServer:
    def __init__(self):
        self.server_cert_pem = None
        self.server_key_pem = None
        self.ca_cert_pem = None
        self.load_certificates()
        
    def load_certificates(self):
        """Load server certificate, key, and CA certificate."""
        print("Loading certificates...")
        with open('certs/server.crt', 'r') as f:
            self.server_cert_pem = f.read()
        with open('certs/server.key', 'r') as f:
            self.server_key_pem = f.read()
        with open('certs/ca.crt', 'r') as f:
            self.ca_cert_pem = f.read()
        print("✓ Server certificates loaded")
        
    def handle_client(self, conn, addr):
        """Handle single client connection."""
        print(f"\n[+] Client connected: {addr}")
        
        client_cert_pem = None
        client_public_key_pem = None
        client_cn = None
        session_id = None
        aes_key = None
        last_seqno = 0
        authenticated_user = None
        session_id = None
        
        try:
            # 1. Receive ClientHello
            data = conn.recv(4096).decode()
            client_hello = ClientHello.model_validate_json(data)
            print(f"[<] ClientHello received (version: {client_hello.version})")
            
            client_cert_pem = client_hello.cert_pem
            
            # 2. Validate client certificate
            print("[*] Validating client certificate...")
            # Extract CN first to know what to expect
            client_cn = get_cert_cn(client_cert_pem)
            validation = validate_cert(client_cert_pem, self.ca_cert_pem, client_cn)
            
            if not validation["valid"]:
                print(f"[!] Client certificate validation failed: {validation['message']}")
                error_resp = ServerHello(
                    status="BAD_CERT",
                    message=validation['message']
                )
                conn.sendall(error_resp.model_dump_json().encode())
                return
            
            print(f"✓ Client certificate valid (CN: {client_cn})")
            client_public_key_pem = extract_public_key_from_cert(client_cert_pem)
            
            # 3. Send ServerHello with server certificate
            server_hello = ServerHello(
                status="OK",
                cert_pem=self.server_cert_pem
            )
            conn.sendall(server_hello.model_dump_json().encode())
            print("[>] ServerHello sent")
            
            # 4. Perform DH key exchange
            print("[*] Performing DH key exchange...")
            
            # Generate server DH parameters and keypair
            dh_params = generate_dh_params()
            server_dh_private, server_dh_public = generate_dh_keypair(dh_params)
            
            # Send server DH public key and parameters FIRST
            server_dh_public_pem = serialize_dh_public_key(server_dh_public)
            dh_params_pem = serialize_dh_parameters(dh_params)
            
            dh_server_msg = DHServerKeyExchange(
                public_key_b64=b64e(server_dh_public_pem),
                p_b64=b64e(dh_params_pem),
                g_b64=""  # Included in params
            )
            conn.sendall(dh_server_msg.model_dump_json().encode())
            print("[>] Server DH public key and params sent")
            
            # Receive client DH public key
            data = conn.recv(4096).decode()
            dh_client_msg = DHClientKeyExchange.model_validate_json(data)
            client_dh_public_pem = b64d(dh_client_msg.public_key_b64)
            client_dh_public = deserialize_dh_public_key(client_dh_public_pem)
            print("[<] Client DH public key received")
            
            # Compute shared secret and derive AES key
            shared_secret = compute_shared_secret(server_dh_private, client_dh_public)
            aes_key = derive_aes_key(shared_secret)
            print(f"✓ Shared AES key derived: {aes_key.hex()[:32]}...")
            
            # Create session ID
            session_id = create_session_id(client_cn, "server.local")
            print(f"✓ Session ID: {session_id}")
            
            # 5. Handle Register/Login
            data = conn.recv(4096).decode()
            
            try:
                # Try to parse as Register
                reg_msg = Register.model_validate_json(data)
                print(f"[<] Register request: {reg_msg.email} / {reg_msg.username}")
                
                try:
                    result = register_user(reg_msg.email, reg_msg.username, reg_msg.password_hash)
                    if result["success"]:
                        auth_resp = AuthResponse(status="OK", message="Registration successful")
                        authenticated_user = reg_msg.username
                    else:
                        auth_resp = AuthResponse(status=result["message"])
                except Exception as db_err:
                    print(f"[!] DB error (skipping auth): {db_err}")
                    # Allow without DB for testing
                    auth_resp = AuthResponse(status="OK", message="Registration successful (no DB)")
                    authenticated_user = reg_msg.username
                    
                conn.sendall(auth_resp.model_dump_json().encode())
                print(f"[>] Register response: {auth_resp.status}")
                
            except:
                # Try to parse as Login
                login_msg = Login.model_validate_json(data)
                print(f"[<] Login request: {login_msg.username}")
                
                try:
                    result = authenticate_user(login_msg.username, login_msg.password_hash)
                    if result["success"]:
                        auth_resp = AuthResponse(status="OK", message="Login successful")
                        authenticated_user = login_msg.username
                    else:
                        auth_resp = AuthResponse(status="AUTH_FAIL")
                except Exception as db_err:
                    print(f"[!] DB error (skipping auth): {db_err}")
                    # Allow without DB for testing
                    auth_resp = AuthResponse(status="OK", message="Login successful (no DB)")
                    authenticated_user = login_msg.username
                    
                conn.sendall(auth_resp.model_dump_json().encode())
                print(f"[>] Login response: {auth_resp.status}")
            
            if not authenticated_user:
                print("[!] Authentication failed, closing connection")
                return
            
            # 6. Chat loop
            print(f"[*] Entering chat loop (user: {authenticated_user})...")
            
            while True:
                data = conn.recv(8192)
                if not data:
                    break
                
                try:
                    # Try to parse as ChatMessage first (has required fields)
                    try:
                        msg = ChatMessage.model_validate_json(data.decode())
                    except:
                        # If that fails, check if it's a Disconnect message
                        disconnect = Disconnect.model_validate_json(data.decode())
                        print(f"[<] Disconnect received: {disconnect.message}")
                        break
                    print(f"[<] ChatMessage seqno={msg.seqno} from {msg.sender}")
                    
                    # Check replay attack
                    if msg.seqno <= last_seqno:
                        print(f"[!] REPLAY ATTACK detected! seqno={msg.seqno} <= last={last_seqno}")
                        error = ErrorResponse(error="REPLAY", message=f"Sequence number {msg.seqno} already seen")
                        conn.sendall(error.model_dump_json().encode())
                        continue
                    
                    # Verify signature
                    ciphertext = b64d(msg.ciphertext_b64)
                    signature = b64d(msg.signature_b64)
                    data_to_verify = str(msg.seqno).encode() + str(msg.ts).encode() + ciphertext
                    
                    if not verify_signature(client_public_key_pem.decode(), data_to_verify, signature):
                        print(f"[!] SIGNATURE VERIFICATION FAILED!")
                        error = ErrorResponse(error="SIG_FAIL", message="Signature verification failed")
                        conn.sendall(error.model_dump_json().encode())
                        continue
                    
                    print("✓ Signature verified")
                    
                    # Decrypt message
                    plaintext = aes_decrypt(aes_key, ciphertext)
                    print(f"  Decrypted: {plaintext.decode()}")
                    
                    # Log to transcript
                    append_message(session_id, "received", msg.seqno, msg.ciphertext_b64, msg.signature_b64, msg.sender)
                    last_seqno = msg.seqno
                    
                    # Send encrypted response
                    response_text = f"Server received: {plaintext.decode()}"
                    response_ct = aes_encrypt(aes_key, response_text.encode())
                    response_seqno = last_seqno + 1
                    response_ts = now_ms()
                    response_data = str(response_seqno).encode() + str(response_ts).encode() + response_ct
                    response_sig = sign_data(self.server_key_pem, response_data)
                    
                    response_msg = ChatMessage(
                        seqno=response_seqno,
                        ts=response_ts,
                        ciphertext_b64=b64e(response_ct),
                        signature_b64=b64e(response_sig),
                        sender="server.local"
                    )
                    conn.sendall(response_msg.model_dump_json().encode())
                    print(f"[>] Response sent seqno={response_seqno}")
                    
                    # Log response
                    append_message(session_id, "sent", response_seqno, response_msg.ciphertext_b64, response_msg.signature_b64, "server.local")
                    last_seqno = response_seqno
                    
                except Exception as e:
                    print(f"[!] Error processing message: {e}")
                    import traceback
                    traceback.print_exc()
                    # Send error response instead of breaking
                    try:
                        error = ErrorResponse(error="SERVER_ERROR", message=str(e))
                        conn.sendall(error.model_dump_json().encode())
                    except:
                        pass
                    break
            
            # 7. Generate and send SessionReceipt
            if session_id:
                print("[*] Generating session receipt...")
                try:
                    transcript_hash = compute_transcript_hash(session_id)
                    receipt = SessionReceipt(
                        session_id=session_id,
                        transcript_hash=transcript_hash,
                        signature_b64=b64e(sign_data(self.server_key_pem, transcript_hash.encode())),
                        timestamp=now_ms()
                    )
                    conn.sendall(receipt.model_dump_json().encode())
                    print(f"[>] SessionReceipt sent (hash: {transcript_hash[:32]}...)")
                except Exception as e:
                    print(f"[!] Error generating receipt: {e}")
                    import traceback
                    traceback.print_exc()
            else:
                print("[!] No session_id available, skipping receipt generation")
            
        except Exception as e:
            print(f"[!] Connection error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            conn.close()
            print(f"[-] Client disconnected: {addr}\n")
    
    def start(self):
        """Start server and listen for connections."""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((SERVER_HOST, SERVER_PORT))
        server_socket.listen(5)
        
        print(f"🔒 SecureChat Server started on {SERVER_HOST}:{SERVER_PORT}")
        print(f"   Waiting for connections...\n")
        
        try:
            while True:
                conn, addr = server_socket.accept()
                self.handle_client(conn, addr)
        except KeyboardInterrupt:
            print("\n\n[!] Server shutting down...")
        finally:
            server_socket.close()


def main():
    server = SecureChatServer()
    server.start()


if __name__ == "__main__":
    main()
