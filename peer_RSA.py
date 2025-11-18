import socket
import threading
import json
import sys
import logging
import base64
import os
import time
import uuid
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asymmetric_padding
from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes # Still needed for HKDF info, but AES methods are replaced
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(name)s] - %(message)s')

class Peer:
    def __init__(self, name, peer_port, tpe_host='127.0.0.1', tpe_port=9999):
        self.name = name
        self.tpe_host = tpe_host
        self.tpe_port = tpe_port
        self.peer_port = peer_port
        self.logger = logging.getLogger(name)
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        self.keyring = {}
        self.sessions = {}
        self.nonce_cache = {}
        self.lock = threading.Lock()
        self.is_running = True

    def _serialize_key(self, key):
        return key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

    def _deserialize_key(self, key_str):
        return serialization.load_pem_public_key(key_str.encode('utf-8'))

    def _derive_symmetric_key(self, shared_secret):
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'handshake data',
            backend=default_backend()
        )
        return hkdf.derive(shared_secret)

    # --- NEW: Caesar Cipher Implementations ---
    def _caesar_encrypt(self, key, plaintext):
        """Encrypts plaintext using a Caesar cipher. Key must be an integer (1-25).
           Only shifts alphabetic characters (a-z, A-Z)."""
        encrypted_text = ""
        for char_code in plaintext.encode('utf-8'): # Operate on byte values for consistency
            if ord('a') <= char_code <= ord('z'):
                shifted = char_code + key
                if shifted > ord('z'):
                    shifted -= 26
                encrypted_text += chr(shifted)
            elif ord('A') <= char_code <= ord('Z'):
                shifted = char_code + key
                if shifted > ord('Z'):
                    shifted -= 26
                encrypted_text += chr(shifted)
            elif ord('0') <= char_code <= ord('9'): # Also shift numbers
                shifted = char_code + key
                if shifted > ord('9'):
                    shifted -= 10
                encrypted_text += chr(shifted)
            else:
                encrypted_text += chr(char_code) # Non-alphanumeric characters are not encrypted
        return encrypted_text

    def _caesar_decrypt(self, key, ciphertext):
        """Decrypts ciphertext from a Caesar cipher. Decryption is just a negative shift."""
        return self._caesar_encrypt(-key, ciphertext)

    # _symmetric_encrypt and _symmetric_decrypt (AES) are still present,
    # but only _symmetric_encrypt is used for the ephemeral key, not message data.
    # The message data uses _caesar_encrypt/_decrypt.
    def _symmetric_encrypt(self, key, plaintext):
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        padder = symmetric_padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(plaintext) + padder.finalize()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        return iv + ciphertext

    def _symmetric_decrypt(self, key, ciphertext):
        iv = ciphertext[:16]
        actual_ciphertext = ciphertext[16:]
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()
        unpadder = symmetric_padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
        return plaintext


    def _sign_data(self, data):
        return self.private_key.sign(
            data,
            asymmetric_padding.PSS(
                mgf=asymmetric_padding.MGF1(hashes.SHA256()),
                salt_length=asymmetric_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    def _verify_signature(self, public_key, signature, data):
        try:
            public_key.verify(
                signature,
                data,
                asymmetric_padding.PSS(
                    mgf=asymmetric_padding.MGF1(hashes.SHA256()),
                    salt_length=asymmetric_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

    def _send_msg(self, sock, message):
        try:
            msg_json = json.dumps(message).encode('utf-8')
            msg_len = len(msg_json).to_bytes(4, 'big')
            sock.sendall(msg_len + msg_json)
        except (BrokenPipeError, ConnectionResetError):
            self.logger.error(f"Connection lost while sending.")

    def _recv_msg(self, sock):
        try:
            raw_msglen = sock.recv(4)
            if not raw_msglen:
                return None
            msglen = int.from_bytes(raw_msglen, 'big')
            data = sock.recv(msglen)
            return json.loads(data.decode('utf-8'))
        except (ConnectionResetError, json.JSONDecodeError, ConnectionAbortedError):
            return None

    def register_with_tpe(self):
        self.logger.info("Registering with TPE...")
        try:
            with socket.create_connection((self.tpe_host, self.tpe_port)) as sock:
                request = {
                    'command': 'REGISTER',
                    'name': self.name,
                    'key': self._serialize_key(self.public_key)
                }
                self._send_msg(sock, request)
                response = self._recv_msg(sock)
                
                if response and response.get('status') == 'SUCCESS':
                    self.logger.info("Registration successful.")
                else:
                    if response:
                        self.logger.error(f"Registration failed: {response.get('message')}")
                    else:
                        self.logger.error("Registration failed: No response from TPE server.")
                    self.is_running = False
        except ConnectionRefusedError:
            self.logger.error("TPE connection refused. Is the server running?")
            self.is_running = False
        except Exception as e:
            self.logger.error(f"An unexpected error occurred during registration: {e}")
            self.is_running = False

    def get_key_from_tpe(self, peer_name):
        if peer_name in self.keyring:
            return self.keyring[peer_name]
        
        self.logger.info(f"Requesting public key for '{peer_name}' from TPE.")
        try:
            with socket.create_connection((self.tpe_host, self.tpe_port)) as sock:
                request = {'command': 'GET_KEY', 'name': peer_name}
                self._send_msg(sock, request)
                response = self._recv_msg(sock)
                if response and response.get('status') == 'SUCCESS':
                    public_key_str = response['key']
                    public_key = self._deserialize_key(public_key_str)
                    self.keyring[peer_name] = public_key
                    self.logger.info(f"Received and stored public key for '{peer_name}'.")
                    return public_key
                else:
                    if response:
                        self.logger.error(f"Failed to get key for '{peer_name}': {response.get('message')}")
                    else:
                        self.logger.error(f"Failed to get key for '{peer_name}': No response from TPE.")
                    return None
        except ConnectionRefusedError:
            self.logger.error("TPE connection refused.")
            return None
        except Exception as e:
            self.logger.error(f"An unexpected error occurred getting key: {e}")
            return None

    def _handle_handshake(self, conn, request):
        sender_name = request['sender']
        self.logger.info(f"Received handshake request from '{sender_name}'.")
        
        sender_public_key = self.get_key_from_tpe(sender_name)
        if not sender_public_key:
            self.logger.error(f"Cannot verify handshake, public key for '{sender_name}' not found.")
            return

        try:
            encrypted_key = base64.b64decode(request['key'])
            ephemeral_key = self.private_key.decrypt(
                encrypted_key,
                asymmetric_padding.OAEP(mgf=asymmetric_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            encrypted_payload = base64.b64decode(request['payload'])
            # Here, the ephemeral_key is used for AES decryption as it's a fixed part of the handshake
            payload_json = self._symmetric_decrypt(ephemeral_key, encrypted_payload)
            signed_secret = json.loads(payload_json)
            secret = base64.b64decode(signed_secret['secret'])
            signature = base64.b64decode(signed_secret['signature'])
        except Exception as e:
            self.logger.error(f"Handshake decryption failed: {e}")
            return
            
        if self._verify_signature(sender_public_key, signature, secret):
            self.logger.info("Handshake signature verified successfully.")
            symmetric_key = self._derive_symmetric_key(secret)
            with self.lock:
                self.sessions[sender_name] = {'key': symmetric_key, 'conn': conn}
                self.nonce_cache[sender_name] = set()
            self.logger.info(f"Secure session established with '{sender_name}'.")
            
            threading.Thread(target=self.handle_secure_data, args=(conn, sender_name), daemon=True).start()
        else:
            self.logger.error("Handshake signature verification FAILED.")
            conn.close()

    def handle_secure_data(self, conn, peer_name):
        while self.is_running:
            message = self._recv_msg(conn)
            if not message:
                self.logger.info(f"Connection with '{peer_name}' closed by them.")
                self._cleanup_session(peer_name)
                break
            
            msg_type = message.get('type')
            
            if msg_type == 'close_notify':
                signature = base64.b64decode(message['signature'])
                peer_public_key = self.keyring[peer_name]
                if self._verify_signature(peer_public_key, signature, b'close_notify'):
                    self.logger.info(f"Received valid close notification from '{peer_name}'. Session terminated.")
                    self._cleanup_session(peer_name)
                else:
                    self.logger.warning(f"Received invalid close notification from '{peer_name}'.")
                break
                
            elif msg_type == 'data':
                session = self.sessions.get(peer_name)
                if not session:
                    break
                
                try:
                    # Deriving a simple integer key from the robust symmetric key for Caesar
                    # Caesar key can be 1-25. Use SHA256 sum to derive a 'random' but consistent key.
                    caesar_key = sum(session['key']) % 25 + 1

                    # MODIFIED: No base64 decode here. Caesar ciphertext is a string.
                    encrypted_data_str = message['data']
                    
                    # MODIFIED: Use Caesar cipher to decrypt
                    decrypted_json = self._caesar_decrypt(caesar_key, encrypted_data_str)
                    
                    payload = json.loads(decrypted_json)
                    
                    nonce = payload['nonce']
                    if nonce in self.nonce_cache[peer_name]:
                        self.logger.warning(f"Replay attack detected from {peer_name}! Nonce: {nonce}")
                        continue
                    self.nonce_cache[peer_name].add(nonce)

                    msg_content = payload['message'].encode('utf-8')
                    signature = base64.b64decode(payload['signature'])
                    data_to_verify = msg_content + nonce.encode('utf-8')
                    
                    peer_public_key = self.keyring[peer_name]
                    if self._verify_signature(peer_public_key, signature, data_to_verify):
                        self.logger.info(f"<- [{peer_name}]: {payload['message']}")
                    else:
                        self.logger.error(f"Message from '{peer_name}' has an INVALID signature!")

                except Exception as e:
                    self.logger.error(f"Error processing secure data from {peer_name}: {e}")
                    break
                    
    def initiate_session(self, target_name, target_host, target_port):
        if target_name in self.sessions:
            self.logger.info(f"Session with '{target_name}' already exists.")
            return

        target_public_key = self.get_key_from_tpe(target_name)
        if not target_public_key:
            return

        try:
            ephemeral_key = os.urandom(32)
            encrypted_key = target_public_key.encrypt(
                ephemeral_key,
                asymmetric_padding.OAEP(mgf=asymmetric_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            dh_secret = os.urandom(32)
            signature = self._sign_data(dh_secret)
            signed_secret = {
                'secret': base64.b64encode(dh_secret).decode('utf-8'),
                'signature': base64.b64encode(signature).decode('utf-8')
            }
            payload_json = json.dumps(signed_secret).encode('utf-8')
            # Here, the ephemeral_key is used for AES encryption as it's a fixed part of the handshake
            encrypted_payload = self._symmetric_encrypt(ephemeral_key, payload_json)
            
            handshake_msg = {
                'type': 'handshake',
                'sender': self.name,
                'key': base64.b64encode(encrypted_key).decode('utf-8'),
                'payload': base64.b64encode(encrypted_payload).decode('utf-8')
            }
            
            conn = socket.create_connection((target_host, target_port))
            self._send_msg(conn, handshake_msg)
            self.logger.info(f"Handshake sent to '{target_name}'.")

            symmetric_key = self._derive_symmetric_key(dh_secret)
            with self.lock:
                self.sessions[target_name] = {'key': symmetric_key, 'conn': conn}
                self.nonce_cache[target_name] = set()
            self.logger.info(f"Secure session established with '{target_name}'.")

            threading.Thread(target=self.handle_secure_data, args=(conn, target_name), daemon=True).start()

        except ConnectionRefusedError:
            self.logger.error(f"Connection refused by {target_name} at {target_host}:{target_port}. Is the peer running and is the port correct?")
        except Exception as e:
            self.logger.error(f"Failed to initiate session with {target_name}: {e}")

    def send_secure_message(self, target_name, message_text):
        session = self.sessions.get(target_name)
        if not session:
            self.logger.warning(f"No active session with '{target_name}'. Use 'connect' first.")
            return

        # Deriving a simple integer key from the robust symmetric key for Caesar
        # Caesar key can be 1-25. Use SHA256 sum to derive a 'random' but consistent key.
        # Ensure the sum is always positive before modulo.
        caesar_key = (sum(session['key']) % 25 + 25) % 25 + 1
            
        nonce = uuid.uuid4().hex
        data_to_sign = message_text.encode('utf-8') + nonce.encode('utf-8')
        signature = self._sign_data(data_to_sign)

        payload = {
            'message': message_text,
            'nonce': nonce,
            'signature': base64.b64encode(signature).decode('utf-8')
        }
        payload_json = json.dumps(payload) # This is now a string, not bytes

        # MODIFIED: Use Caesar cipher instead of AES for the actual message payload
        encrypted_payload_str = self._caesar_encrypt(caesar_key, payload_json)
        
        message = {
            'type': 'data',
            # MODIFIED: Send the encrypted string directly. No base64 encoding needed
            'data': encrypted_payload_str
        }
        
        self._send_msg(session['conn'], message)
        self.logger.info(f"-> [{target_name}]: {message_text}")
    
    def terminate_session(self, target_name):
        session = self.sessions.get(target_name)
        if not session:
            self.logger.warning(f"No active session with '{target_name}'.")
            return
        
        signature = self._sign_data(b'close_notify')
        message = {
            'type': 'close_notify',
            'signature': base64.b64encode(signature).decode('utf-8')
        }
        self._send_msg(session['conn'], message)
        self.logger.info(f"Sent close notification to '{target_name}'.")
        self._cleanup_session(target_name)
        
    def _cleanup_session(self, peer_name):
        with self.lock:
            if peer_name in self.sessions:
                self.sessions[peer_name]['conn'].close()
                del self.sessions[peer_name]
            if peer_name in self.nonce_cache:
                del self.nonce_cache[peer_name]
    
    def listen_thread(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(('0.0.0.0', self.peer_port))
        server_socket.listen(5)
        self.logger.info(f"Listening for other peers on port {self.peer_port}...")

        while self.is_running:
            try:
                conn, addr = server_socket.accept()
                message = self._recv_msg(conn)
                if message and message.get('type') == 'handshake':
                    self._handle_handshake(conn, message)
                else:
                    self.logger.warning("Received non-handshake message on main listener. Ignoring.")
                    conn.close()
            except Exception as e:
                if self.is_running:
                    self.logger.error(f"Error in listening thread: {e}")
                break
        server_socket.close()

    def run_cli(self):
        print("\n--- Peer CLI ---")
        print("Commands:")
        print("  connect <name> <host> <port>  - Establish a secure session with a peer.")
        print("  send <name> <message>       - Send a secure message.")
        print("  close <name>                - Terminate a session with a peer.")
        print("  exit                        - Shutdown the peer.")
        print("----------------\n")
        
        while self.is_running:
            try:
                cmd_input = input(f"[{self.name}]> ").strip().split()
                if not cmd_input:
                    continue
                
                command = cmd_input[0].lower()
                
                if command == 'connect':
                    target_name = cmd_input[1]
                    target_host = cmd_input[2]
                    target_port = int(cmd_input[3])
                    self.initiate_session(target_name, target_host, target_port)
                
                elif command == 'send':
                    target_name = cmd_input[1]
                    message = " ".join(cmd_input[2:])
                    self.send_secure_message(target_name, message)

                elif command == 'close':
                    target_name = cmd_input[1]
                    self.terminate_session(target_name)

                elif command == 'exit':
                    self.is_running = False
                    for name in list(self.sessions.keys()):
                        self.terminate_session(name)
                    time.sleep(0.5)
                    self.logger.info("Shutting down.")
                    break
                else:
                    print("Unknown command.")
            except IndexError:
                print("Invalid command syntax.")
            except Exception as e:
                self.logger.error(f"An error occurred in CLI: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python peer.py <name> <port>")
        sys.exit(1)

    peer_name = sys.argv[1]
    peer_port = int(sys.argv[2])

    peer = Peer(peer_name, peer_port)
    
    peer.register_with_tpe()
    if not peer.is_running:
        sys.exit(1)

    listener = threading.Thread(target=peer.listen_thread, daemon=True)
    listener.start()

    peer.run_cli()
