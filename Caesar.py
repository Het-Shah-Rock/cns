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
