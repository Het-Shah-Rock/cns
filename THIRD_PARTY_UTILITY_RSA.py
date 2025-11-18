import socket
import threading
import random
import time
import math
import string
import sys

class Logger:
    """A simple logger to format and print output from different entities."""
    @staticmethod
    def log(entity, message):
        print(f"[{entity:^12}] {message}")
class ThirdParty:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.public_key_directory = {}
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def handle_client(self, conn, addr):
        """Handles requests from clients (Sender/Receiver)."""
        Logger.log("Third Party", f"Connection established with {addr}")
        try:
            with conn:
                data = conn.recv(1024).decode()
                if not data:
                    return

                parts = data.split()
                command = parts[0]
                identity = parts[1]

                if command == "REGISTER":
                    key_str = parts[2]
                    e, n = map(int, key_str.split(','))
                    self.public_key_directory[identity] = (e, n)
                    Logger.log("Third Party", f"Registered public key for '{identity}': {(e, n)}")
                    conn.sendall(b"SUCCESS: Registration complete.")
                elif command == "GETKEY":
                    Logger.log("Third Party", f"Received public key request for '{identity}'.")
                    if identity in self.public_key_directory:
                        key = self.public_key_directory[identity]
                        response = f"{key[0]},{key[1]}"
                        Logger.log("Third Party", f"Sending public key of '{identity}': {response}")
                        conn.sendall(response.encode())
                    else:
                        Logger.log("Third Party", f"Error: No key found for '{identity}'.")
                        conn.sendall(b"ERROR: Identity not found.")
        except Exception as e:
            Logger.log("Third Party", f"Error handling client {addr}: {e}")

    def run(self):
        """Starts the Third-Party server."""
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen()
        Logger.log("Third Party", f"Server listening on {self.host}:{self.port}")
        self.server_socket.settimeout(1) # Timeout to check stop_threads flag

        while not stop_threads:
            try:
                conn, addr = self.server_socket.accept()
                client_thread = threading.Thread(target=self.handle_client, args=(conn, addr))
                client_thread.start()
            except socket.timeout:
                continue # Allows checking stop_threads flag
        
        self.server_socket.close()
        Logger.log("Third Party", "Server has been shut down.")