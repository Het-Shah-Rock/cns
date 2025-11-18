class Hill:
    def __init__(self, key_matrix):
        self.key_matrix = np.array(key_matrix)
        if self.key_matrix.shape[0] != self.key_matrix.shape[1]:
            raise ValueError("Key matrix must be square.")
        
        # Check if matrix is invertible mod 26
        det = int(np.round(np.linalg.det(self.key_matrix))) % 26
        if det == 0 or np.gcd(det, 26) != 1:
            raise ValueError("Key matrix is not invertible mod 26.")
        
        self.decrypt_key = self._get_inverse_matrix()
        
    def _get_inverse_matrix(self):
        """Calculates the modular inverse of the key matrix."""
        det = int(np.round(np.linalg.det(self.key_matrix)))
        det_inv = mod_inverse(det % 26, 26)
        
        # Adjugate matrix
        adjugate = np.round(det * np.linalg.inv(self.key_matrix)).astype(int)
        
        # Inverse = det_inv * adjugate (mod 26)
        inverse_matrix = (det_inv * adjugate) % 26
        return inverse_matrix

    def _process(self, text, matrix):
        """Helper function for both encryption and decryption."""
        text = prepare_text(text)
        n = self.key_matrix.shape[0]
        
        # Pad text if necessary
        if len(text) % n != 0:
            padding = n - (len(text) % n)
            text += 'X' * padding
            
        result = ""
        for i in range(0, len(text), n):
            block = np.array([ord(c) - ord('A') for c in text[i:i+n]])
            encrypted_block = np.dot(matrix, block) % 26
            result += "".join([chr(x + ord('A')) for x in encrypted_block])
        return result

    def encrypt(self, plaintext):
        """Encrypts text using Hill Cipher."""
        return self._process(plaintext, self.key_matrix)

    def decrypt(self, ciphertext):
        """Decrypts text from Hill Cipher."""
        return self._process(ciphertext, self.decrypt_key)