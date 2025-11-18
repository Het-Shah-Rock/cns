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