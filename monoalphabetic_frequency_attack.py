def monoalphabetic_frequency_attack(ciphertext):
    """
    Performs a frequency analysis attack on a monoalphabetic cipher.
    Note: This is a heuristic and may require manual tweaking for a perfect decryption.
    A true brute-force (26!) is computationally impossible.
    """
    print("--- Monoalphabetic Cipher Frequency Attack ---")
    ciphertext = prepare_text(ciphertext)
    
    # Calculate frequencies in the ciphertext
    cipher_freqs = Counter(ciphertext)
    sorted_cipher_freqs = sorted(cipher_freqs, key=cipher_freqs.get, reverse=True)
    
    print("Ciphertext frequencies (most common first):", sorted_cipher_freqs)
    print("English frequencies (most common first):   ", SORTED_ENGLISH_FREQS)

    # Create a potential key by mapping frequent cipher letters to frequent English letters
    # e.g., if 'X' is most common in cipher, map it to 'E'
    potential_key_map = {}
    for i in range(len(sorted_cipher_freqs)):
        cipher_char = sorted_cipher_freqs[i]
        english_char = SORTED_ENGLISH_FREQS[i]
        potential_key_map[cipher_char] = english_char

    # Decrypt using the potential key
    plaintext = ""
    for char in ciphertext:
        plaintext += potential_key_map.get(char, '?')

    print("\nPotential Key Mapping (Cipher -> Plain):")
    print(potential_key_map)
    print("\nPotential Decryption:")
    print(plaintext)
    print("-" * 35)
