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
