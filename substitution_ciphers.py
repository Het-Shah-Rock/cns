import numpy as np
import re

# --- UTILITY FUNCTIONS ---
def prepare_text(text):
    """Converts text to uppercase and removes non-alphabetic characters."""
    return re.sub(r'[^A-Z]', '', text.upper())

def egcd(a, b):
    """Extended Euclidean Algorithm to find the modular inverse."""
    if a == 0:
        return (b, 0, 1)
    else:
        g, y, x = egcd(b % a, a)
        return (g, x - (b // a) * y, y)

def mod_inverse(a, m):
    """Finds the modular inverse of a under modulo m."""
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    return x % m

# --- 1. CAESAR CIPHER ---
class Caesar:
    @staticmethod
    def encrypt(plaintext, shift):
        """Encrypts text using Caesar Cipher."""
        plaintext = prepare_text(plaintext)
        ciphertext = ""
        for char in plaintext:
            shifted = ord(char) + shift
            if char.isalpha():
                # Wrap around the alphabet
                if shifted > ord('Z'):
                    shifted -= 26
                elif shifted < ord('A'):
                    shifted += 26
                ciphertext += chr(shifted)
            else:
                ciphertext += char
        return ciphertext

    @staticmethod
    def decrypt(ciphertext, shift):
        """Decrypts text from Caesar Cipher."""
        # Decryption is just a negative shift
        return Caesar.encrypt(ciphertext, -shift)

# --- 2. MONOALPHABETIC CIPHER ---
class Monoalphabetic:
    @staticmethod
    def generate_key():
        """Generates a random monoalphabetic key."""
        alphabet = list('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        np.random.shuffle(alphabet)
        return "".join(alphabet)

    @staticmethod
    def encrypt(plaintext, key):
        """Encrypts text using a Monoalphabetic Cipher key."""
        plaintext = prepare_text(plaintext)
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        if len(key) != 26 or not all(c in key for c in alphabet):
             raise ValueError("Key must be a 26-character permutation of the alphabet.")
        
        mapping = str.maketrans(alphabet, key)
        return plaintext.translate(mapping)

    @staticmethod
    def decrypt(ciphertext, key):
        """Decrypts text from a Monoalphabetic Cipher key."""
        ciphertext = prepare_text(ciphertext)
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        if len(key) != 26 or not all(c in key for c in alphabet):
             raise ValueError("Key must be a 26-character permutation of the alphabet.")

        mapping = str.maketrans(key, alphabet)
        return ciphertext.translate(mapping)

# --- 3. PLAYFAIR CIPHER ---
class Playfair:
    def __init__(self, key):
        self.key_matrix = self._generate_key_matrix(key)

    def _generate_key_matrix(self, key):
        """Generates the 5x5 Playfair key matrix."""
        key = prepare_text(key)
        # Alphabet, treating 'J' as 'I'
        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        
        # Create a unique character sequence from the key + alphabet
        char_sequence = []
        for char in key + alphabet:
            if char not in char_sequence:
                char_sequence.append(char)
        
        # Populate the 5x5 matrix
        matrix = np.array(char_sequence).reshape(5, 5)
        return matrix

    def _find_pos(self, char):
        """Finds the row and column of a character in the key matrix."""
        if char == 'J': char = 'I'
        # np.where returns a tuple of arrays (row_indices, col_indices)
        row, col = np.where(self.key_matrix == char)
        return row[0], col[0]

    def _prepare_input(self, plaintext):
        """Prepares plaintext for Playfair encryption."""
        plaintext = prepare_text(plaintext).replace('J', 'I')
        
        # Insert 'X' between identical digraph letters
        i = 0
        while i < len(plaintext) - 1:
            if plaintext[i] == plaintext[i+1]:
                plaintext = plaintext[:i+1] + 'X' + plaintext[i+1:]
            i += 2
        
        # If length is odd, append 'X'
        if len(plaintext) % 2 != 0:
            plaintext += 'X'
        
        # Split into digraphs
        return [plaintext[i:i+2] for i in range(0, len(plaintext), 2)]

    def encrypt(self, plaintext):
        """Encrypts text using Playfair Cipher."""
        digraphs = self._prepare_input(plaintext)
        ciphertext = ""
        for d in digraphs:
            r1, c1 = self._find_pos(d[0])
            r2, c2 = self._find_pos(d[1])
            
            # Case 1: Same row
            if r1 == r2:
                ciphertext += self.key_matrix[r1, (c1 + 1) % 5]
                ciphertext += self.key_matrix[r2, (c2 + 1) % 5]
            # Case 2: Same column
            elif c1 == c2:
                ciphertext += self.key_matrix[(r1 + 1) % 5, c1]
                ciphertext += self.key_matrix[(r2 + 1) % 5, c2]
            # Case 3: Forming a rectangle
            else:
                ciphertext += self.key_matrix[r1, c2]
                ciphertext += self.key_matrix[r2, c1]
        return ciphertext

    def decrypt(self, ciphertext):
        """Decrypts text from Playfair Cipher."""
        ciphertext = prepare_text(ciphertext)
        digraphs = [ciphertext[i:i+2] for i in range(0, len(ciphertext), 2)]
        plaintext = ""
        for d in digraphs:
            r1, c1 = self._find_pos(d[0])
            r2, c2 = self._find_pos(d[1])

            # Case 1: Same row
            if r1 == r2:
                plaintext += self.key_matrix[r1, (c1 - 1) % 5]
                plaintext += self.key_matrix[r2, (c2 - 1) % 5]
            # Case 2: Same column
            elif c1 == c2:
                plaintext += self.key_matrix[(r1 - 1) % 5, c1]
                plaintext += self.key_matrix[(r2 - 1) % 5, c2]
            # Case 3: Forming a rectangle
            else:
                plaintext += self.key_matrix[r1, c2]
                plaintext += self.key_matrix[r2, c1]
        return plaintext

# --- 4. HILL CIPHER ---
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

# --- 5. POLYALPHABETIC (VIGENERE) CIPHER ---
class Vigenere:
    def _generate_full_key(self, text, key):
        """Repeats the key to match the length of the text."""
        key = prepare_text(key)
        text = prepare_text(text)
        full_key = ""
        key_index = 0
        for i in range(len(text)):
            full_key += key[key_index]
            key_index = (key_index + 1) % len(key)
        return full_key

    def encrypt(self, plaintext, key):
        """Encrypts text using Vigenere Cipher."""
        plaintext = prepare_text(plaintext)
        full_key = self._generate_full_key(plaintext, key)
        ciphertext = ""
        for i in range(len(plaintext)):
            shift = ord(full_key[i]) - ord('A')
            encrypted_char = chr(((ord(plaintext[i]) - ord('A') + shift) % 26) + ord('A'))
            ciphertext += encrypted_char
        return ciphertext

    def decrypt(self, ciphertext, key):
        """Decrypts text from Vigenere Cipher."""
        ciphertext = prepare_text(ciphertext)
        full_key = self._generate_full_key(ciphertext, key)
        plaintext = ""
        for i in range(len(ciphertext)):
            shift = ord(full_key[i]) - ord('A')
            decrypted_char = chr(((ord(ciphertext[i]) - ord('A') - shift + 26) % 26) + ord('A'))
            plaintext += decrypted_char
        return plaintext

# --- DEMONSTRATION & PAIR GENERATION ---
if __name__ == '__main__':
    with open("plain_cipher_pairs.txt", "w") as f:
        print("--- Substitution Cipher Implementations ---")
        f.write("--- Substitution Cipher Implementations ---\n\n")

        # 1. Caesar Cipher
        plain1 = "defend the east wall of the castle"
        key1 = 3
        cipher1 = Caesar.encrypt(plain1, key1)
        print(f"Caesar Plaintext:  {plain1}")
        print(f"Caesar Ciphertext: {cipher1}")
        f.write(f"Caesar Cipher\nPlaintext: {plain1}\nCiphertext: {cipher1}\nKey: {key1}\n\n")

        # 2. Monoalphabetic Cipher
        plain2 = "this is a secret message"
        key2 = Monoalphabetic.generate_key() # QWERTYUIOPASDFGHJKLZXCVBNM
        cipher2 = Monoalphabetic.encrypt(plain2, key2)
        print(f"\nMonoalphabetic Plaintext:  {plain2}")
        print(f"Monoalphabetic Ciphertext: {cipher2}")
        f.write(f"Monoalphabetic Cipher\nPlaintext: {plain2}\nCiphertext: {cipher2}\nKey: {key2}\n\n")

        # 3. Playfair Cipher
        plain3 = "hidethegoldinthetreestump"
        key3 = "PLAYFAIREXAMPLE"
        playfair_cipher = Playfair(key3)
        cipher3 = playfair_cipher.encrypt(plain3)
        print(f"\nPlayfair Plaintext:  {plain3}")
        print(f"Playfair Ciphertext: {cipher3}")
        f.write(f"Playfair Cipher\nPlaintext: {plain3}\nCiphertext: {cipher3}\nKey: {key3}\n\n")

        # 4. Hill Cipher (using a 2x2 matrix)
        plain4 = "short example"
        # Key: GYBNQKURP (must be invertible mod 26)
        key4 = [[6, 24], [1, 13]]
        try:
            hill_cipher = Hill(key4)
            cipher4 = hill_cipher.encrypt(plain4)
            print(f"\nHill Plaintext:  {plain4}")
            print(f"Hill Ciphertext: {cipher4}")
            f.write(f"Hill Cipher\nPlaintext: {plain4}\nCiphertext: {cipher4}\nKey Matrix:\n{np.array(key4)}\n\n")
        except ValueError as e:
            print(f"\nHill Cipher Error: {e}")
            f.write(f"Hill Cipher Error: {e}\n\n")


        # 5. Vigenere Cipher
        plain5 = "wearediscoveredsaveyourself"
        key5 = "deceptive"
        vigenere_cipher = Vigenere()
        cipher5 = vigenere_cipher.encrypt(plain5, key5)
        print(f"\nVigenere Plaintext:  {plain5}")
        print(f"Vigenere Ciphertext: {cipher5}")
        f.write(f"Vigenere Cipher\nPlaintext: {plain5}\nCiphertext: {cipher5}\nKey: {key5}\n\n")

    print("\nGenerated 'plain_cipher_pairs.txt' with sample outputs.")
