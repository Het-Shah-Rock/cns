def caesar_brute_force(ciphertext):
    """
    Performs a brute-force attack on Caesar cipher by trying all possible keys.
    """
    print("--- Caesar Cipher Brute-Force Attack ---")
    ciphertext = prepare_text(ciphertext)
    for shift in range(26):
        plaintext = ""
        for char in ciphertext:
            shifted = ord(char) - shift
            if shifted < ord('A'):
                shifted += 26
            plaintext += chr(shifted)
        print(f"Key #{shift:02d}: {plaintext}")
    print("-" * 35)
 cipher1 = "GHIHQGWKHHDVWZDOORIWKHFDVWOH"
    caesar_brute_force(cipher1)