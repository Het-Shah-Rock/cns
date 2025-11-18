def egcd(a, b):
    if a == 0: return (b, 0, 1)
    g, y, x = egcd(b % a, a)
    return (g, x - (b // a) * y, y)

def mod_inverse(a, m):
    g, x, y = egcd(a, m)
    if g != 1: raise Exception('Modular inverse does not exist')
    return x % m

def hill_known_plaintext_attack(plaintext, ciphertext, n):
    """
    Recovers the key matrix for a Hill cipher using a known plaintext.
    n is the dimension of the key matrix (e.g., 2 for 2x2).
    """
    print(f"--- Hill Cipher Known-Plaintext Attack (for {n}x{n} matrix) ---")
    plaintext = prepare_text(plaintext)
    ciphertext = prepare_text(ciphertext)

    if len(plaintext) < n*n:
        print(f"Error: Need at least {n*n} characters of known plaintext.")
        return

    # Take the first n*n characters to form matrices
    P = np.array([ord(c) - ord('A') for c in plaintext[:n*n]]).reshape(n, n)
    C = np.array([ord(c) - ord('A') for c in ciphertext[:n*n]]).reshape(n, n)

    try:
        # P_inv = (det(P)^-1 * adj(P)) mod 26
        det_P = int(np.round(np.linalg.det(P)))
        det_P_inv = mod_inverse(det_P % 26, 26)
        
        P_adj = np.round(det_P * np.linalg.inv(P)).astype(int)
        P_inv = (det_P_inv * P_adj) % 26
        
        # Key = C * P_inv (mod 26)
        # Note: In matrix multiplication K * P = C, so K = C * P_inv
        # We need to transpose because of how vectors are handled (columns vs rows)
        # K = P_inv_T * C_T
        key_matrix = np.dot(P_inv.T, C.T).T % 26
        
        print("Recovered Key Matrix:")
        print(key_matrix.astype(int))
        
    except Exception as e:
        print(f"Failed to find key. The plaintext matrix might not be invertible. Error: {e}")
    print("-" * 35)
