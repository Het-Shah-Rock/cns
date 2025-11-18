# tpe_server.py

import socket
import threading
import json
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - [TPE_SERVER] - %(message)s')

class TPEServer:
    """
    Third-Party Entity (TPE) Server.
    Manages a directory of peer identities and their public keys.
    """
    def __init__(self, host='127.0.0.1', port=9999):
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.public_key_directory = {}
        self.directory_lock = threading.Lock() # To ensure thread-safe access to the directory

    def handle_client(self, conn, addr):
        """Handle incoming connection from a peer."""
        logging.info(f"New connection from {addr}")
        try:
            while True:
                # Receive the 4-byte length prefix
                raw_msglen = conn.recv(4)
                if not raw_msglen:
                    break
                msglen = int.from_bytes(raw_msglen, 'big')
                
                # Receive the actual message
                data = conn.recv(msglen)
                if not data:
                    break
                
                request = json.loads(data.decode('utf-8'))
                command = request.get('command')
                response = {}

                if command == 'REGISTER':
                    peer_name = request.get('name')
                    public_key = request.get('key')
                    with self.directory_lock:
                        self.public_key_directory[peer_name] = public_key
                    response = {'status': 'SUCCESS', 'message': f"'{peer_name}' registered."}
                    logging.info(f"Registered {peer_name} with public key.")

                elif command == 'GET_KEY':
                    peer_name = request.get('name')
                    with self.directory_lock:
                        public_key = self.public_key_directory.get(peer_name)
                    
                    if public_key:
                        response = {'status': 'SUCCESS', 'name': peer_name, 'key': public_key}
                        logging.info(f"Sent public key for '{peer_name}' to {addr}.")
                    else:
                        response = {'status': 'ERROR', 'message': f"Key for '{peer_name}' not found."}
                        logging.warning(f"Key request for unknown peer '{peer_name}' from {addr}.")
                else:
                    response = {'status': 'ERROR', 'message': 'Invalid command.'}

                # Send response back to the peer
                response_bytes = json.dumps(response).encode('utf-8')
                response_len = len(response_bytes).to_bytes(4, 'big')
                conn.sendall(response_len + response_bytes)

        except (ConnectionResetError, json.JSONDecodeError) as e:
            logging.error(f"Error with connection {addr}: {e}")
        finally:
            logging.info(f"Connection from {addr} closed.")
            conn.close()

    def start(self):
        """Start the TPE server to listen for connections."""
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        logging.info(f"TPE Server started on {self.host}:{self.port}")

        try:
            while True:
                conn, addr = self.server_socket.accept()
                client_thread = threading.Thread(target=self.handle_client, args=(conn, addr))
                client_thread.daemon = True
                client_thread.start()
        except KeyboardInterrupt:
            logging.info("Shutting down TPE Server.")
        finally:
            self.server_socket.close()

if __name__ == "__main__":
    tpe_server = TPEServer()
    tpe_server.start()