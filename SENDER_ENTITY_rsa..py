class Sender:
    def __init__(self, my_id, third_party_addr, receiver_addr):
        self.id = my_id
        self.third_party_addr = third_party_addr
        self.receiver_addr = receiver_addr
        self.public_key = None
        self.private_key = None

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

    def send_message(self, receiver_id):
        """Initiates the two-stage message sending process."""
        Logger.log(self.id, f"Preparing to send a message to '{receiver_id}'.")

        # Get receiver's public key from Third Party
        receiver_public_key = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect(self.third_party_addr)
                request = f"GETKEY {receiver_id}"
                Logger.log(self.id, f"Requesting '{receiver_id}'s' public key from Third Party.")
                s.sendall(request.encode())
                response = s.recv(1024).decode()
                if "ERROR" in response:
                    Logger.log(self.id, f"Third Party Error: {response}")
                    return
                e, n = map(int, response.split(','))
                receiver_public_key = (e, n)
                Logger.log(self.id, f"Received public key for '{receiver_id}': {receiver_public_key}")
        except Exception as e:
            Logger.log(self.id, f"Failed to get public key: {e}")
            return

        if not receiver_public_key:
            return

        # Stage 1: Generate, encrypt, and send the symmetric key
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                Logger.log(self.id, f"Connecting to receiver '{receiver_id}' at {self.receiver_addr}")
                s.connect(self.receiver_addr)

                symmetric_key = CryptoUtils.generate_symmetric_key(256) # 256-char key
                Logger.log(self.id, "Generated a 256-character symmetric key.")
                Logger.log(self.id, f"Symmetric Key (first 30 chars): '{symmetric_key[:30]}...'")

                sym_key_int = CryptoUtils.string_to_int(symmetric_key)
                encrypted_sym_key_int = CryptoUtils.encrypt_asymmetric(receiver_public_key, sym_key_int)
                Logger.log(self.id, f"Encrypted symmetric key with '{receiver_id}'s' public key: {encrypted_sym_key_int}")
                
                s.sendall(str(encrypted_sym_key_int).encode())
                ack = s.recv(1024).decode()
                Logger.log(self.id, f"Received ACK from receiver: '{ack}'")

                # Stage 2: Encrypt and send the large message
                Logger.log(self.id, "Generating a large message (>10k chars)...")
                large_message = "This is the beginning of a very long message designed for testing. " + \
                                ''.join(random.choices(string.ascii_letters + string.digits + ' ', k=10000))
                Logger.log(self.id, f"Plaintext Message (first 50 chars): '{large_message[:50]}...'")

                encrypted_message = CryptoUtils.encrypt_symmetric(symmetric_key, large_message)
                Logger.log(self.id, f"Encrypted message with symmetric key ({len(encrypted_message)} bytes).")
                Logger.log(self.id, f"Encrypted Message (first 50 chars): '{encrypted_message[:50]}...'")

                Logger.log(self.id, "Sending encrypted message to receiver...")
                s.sendall(encrypted_message.encode('latin-1'))
                Logger.log(self.id, "Message sent successfully.")

        except Exception as e:
            Logger.log(self.id, f"An error occurred during message sending: {e}")

# ==============================================================================
#  MAIN EXECUTION BLOCK
# ==============================================================================

if __name__ == "__main__":
    # Instantiate the three entities
    third_party = ThirdParty(HOST, THIRD_PARTY_PORT)
    receiver = Receiver(HOST, RECEIVER_PORT, RECEIVER_ID, (HOST, THIRD_PARTY_PORT))
    sender = Sender(SENDER_ID, (HOST, THIRD_PARTY_PORT), (HOST, RECEIVER_PORT))

    # Start the server threads
    tp_thread = threading.Thread(target=third_party.run)
    receiver_thread = threading.Thread(target=receiver.run_server)
    
    tp_thread.start()
    receiver_thread.start()

    # Give servers a moment to start up
    time.sleep(1)

    # --- AUTOMATED SIMULATION ---
    print("\n" + "="*25 + " STARTING SIMULATION " + "="*25 + "\n")
    
    # Step 1: Receiver registers
    Logger.log("SIMULATION", f"--> {RECEIVER_ID} is registering with the Third Party...")
    receiver.register_with_third_party()
    print("-" * 70)
    time.sleep(1)

    # Step 2: Sender registers
    Logger.log("SIMULATION", f"--> {SENDER_ID} is registering with the Third Party...")
    sender.register_with_third_party()
    print("-" * 70)
    time.sleep(1)

    # Step 3: Sender sends a message to Receiver
    Logger.log("SIMULATION", f"--> {SENDER_ID} is sending a message to {RECEIVER_ID}...")
    sender.send_message(RECEIVER_ID)
    print("-" * 70)

    # --- SHUTDOWN ---
    time.sleep(3) # Wait for message processing to complete
    Logger.log("SIMULATION", "--> Simulation finished. Shutting down servers.")
    stop_threads = True
    tp_thread.join()
    receiver_thread.join()
    
    print("\n" + "="*27 + " SIMULATION ENDED " + "="*28 + "\n")