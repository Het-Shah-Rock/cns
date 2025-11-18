class Receiver:
    def __init__(self, host, port, my_id, third_party_addr):
        self.host = host
        self.port = port
        self.id = my_id
        self.third_party_addr = third_party_addr
        self.public_key = None
        self.private_key = None
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def register_with_third_party(self):
        """Generates keys and registers public key with the Third Party."""
        Logger.log(self.id, "Generating asymmetric key pair...")
        self.public_key, self.private_key, p, q = CryptoUtils.generate_asymmetric_keys()
        Logger.log(self.id, f"Primes p={p}, q={q}")
        Logger.log(self.id, f"Public Key (e, n) = {self.public_key}")
        Logger.log(self.id, f"Private Key (d, n) = {self.private_key}")

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect(self.third_party_addr)
                key_str = f"{self.public_key[0]},{self.public_key[1]}"
                request = f"REGISTER {self.id} {key_str}"
                Logger.log(self.id, f"Sending registration request to Third Party: '{request}'")
                s.sendall(request.encode())
                response = s.recv(1024).decode()
                Logger.log(self.id, f"Received from Third Party: '{response}'")
        except Exception as e:
            Logger.log(self.id, f"Registration failed: {e}")

    def handle_sender_connection(self, conn, addr):
        """Handles the two-stage message reception from the Sender."""
        Logger.log(self.id, f"Accepted connection from sender {addr}")
        try:
            with conn:
                # Stage 1: Receive and decrypt the symmetric key
                Logger.log(self.id, "Waiting to receive the encrypted symmetric key...")
                encrypted_sym_key_int = int(conn.recv(1024).decode())
                Logger.log(self.id, f"Received encrypted symmetric key (as integer): {encrypted_sym_key_int}")

                decrypted_sym_key_int = CryptoUtils.decrypt_asymmetric(self.private_key, encrypted_sym_key_int)
                symmetric_key = CryptoUtils.int_to_string(decrypted_sym_key_int)
                Logger.log(self.id, f"Decrypted symmetric key using private key.")
                Logger.log(self.id, f"Symmetric Key (first 30 chars): '{symmetric_key[:30]}...'")
                conn.sendall(b"ACK: Key received")

                # Stage 2: Receive and decrypt the main message
                Logger.log(self.id, "Waiting to receive the encrypted message...")
                encrypted_message_bytes = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    encrypted_message_bytes += chunk
                
                Logger.log(self.id, f"Received encrypted message ({len(encrypted_message_bytes)} bytes).")
                encrypted_message_preview = encrypted_message_bytes.decode('latin-1')[:50]
                Logger.log(self.id, f"Encrypted Message (first 50 chars): '{encrypted_message_preview}...'")

                decrypted_message = CryptoUtils.decrypt_symmetric(symmetric_key, encrypted_message_bytes)
                Logger.log(self.id, "Decrypted message using symmetric key.")
                Logger.log(self.id, f"SUCCESS! Final message received.")
                print("-" * 70)
                print(f"[{self.id:^12}] DECRYPTED MESSAGE (first 100 chars):")
                print(f"[{self.id:^12}] '{decrypted_message[:100]}...'")
                print("-" * 70)

        except Exception as e:
            Logger.log(self.id, f"Error during communication with sender: {e}")

    def run_server(self):
        """Starts the Receiver's server to listen for sender connections."""
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen()
        Logger.log(self.id, f"Receiver server listening on {self.host}:{self.port}")
        self.server_socket.settimeout(1)

        while not stop_threads:
            try:
                conn, addr = self.server_socket.accept()
                handler_thread = threading.Thread(target=self.handle_sender_connection, args=(conn, addr))
                handler_thread.start()
            except socket.timeout:
                continue
        
        self.server_socket.close()
        Logger.log(self.id, "Receiver server has been shut down.")