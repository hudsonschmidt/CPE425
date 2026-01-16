from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

# Padding
def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
        
    return data + (pad_len * bytes([pad_len]))

def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError("Invalid padded length")
    
    pad_len = data[-1] # last byte value is pad length
    return data[:-pad_len]

# Helpers
def split_blocks(data, block_size=16):
    """Split bytes into a list of block_size chunks."""
    return [data[i:i+block_size] for i in range(0, len(data), block_size)]

def flip_one_bit(data_bytes, index=0, bitmask=0x01):
    """Flip exactly one bit at data_bytes[index]."""
    b = bytearray(data_bytes)
    b[index] ^= bitmask
    return bytes(b)

# Encryption/Decrpytion
# ECB
def encrypt_ecb(pt):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pkcs7_pad(pt, 16))

def decrypt_ecb(ct):
    cipher = AES.new(key, AES.MODE_ECB)
    return pkcs7_unpad(cipher.decrypt(ct), 16)

# CBC
def encrypt_cbc(pt, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return cipher.encrypt(pkcs7_pad(pt, 16))

def decrypt_cbc(ct, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return pkcs7_unpad(cipher.decrypt(ct), 16)

# CFB
def encrypt_cfb(pt, iv):
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    return cipher.encrypt(pt)

def decrypt_cfb(ct, iv):
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    return cipher.decrypt(ct)

# OFB
def encrypt_ofb(pt, iv):
    cipher = AES.new(key, AES.MODE_OFB, iv=iv)
    return cipher.encrypt(pt)

def decrypt_ofb(ct, iv):
    cipher = AES.new(key, AES.MODE_OFB, iv=iv)
    return cipher.decrypt(ct)

# CTR
def encrypt_ctr(pt, nonce):
    cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
    return cipher.encrypt(pt)

def decrypt_ctr(ct, nonce):
    cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
    return cipher.decrypt(ct)

# Analysis
def analyze(mode_name, encrypt_func, decrypt_funct, needs_iv=False, needs_nonce=False):
    print("\n\n\nMode:", mode_name)

    # iv
    if needs_iv:
        iv = get_random_bytes(16)
    else:
        iv = None

    # nonce
    if needs_nonce:
        nonce = get_random_bytes(8)
    else:
        nonce = None

    # make sure function is called with correct params
    if needs_iv:
        ct = encrypt_func(plaintext, iv)
    elif needs_nonce:
        ct = encrypt_func(plaintext, nonce)
    else:
        ct = encrypt_func(plaintext)
    print("Ciphertext length:", len(ct))

    # Pattern preservation
    # Compare ciphertext blocks to see if identical plaintext blocks produce identical ciphertext blocks
    print("\nPattern Preservation:")
    ct_blocks = split_blocks(ct, 16)
    unique_blocks = len(set(ct_blocks))
    print("Ciphertext blocks:", "total:", len(ct_blocks), "| unique:", unique_blocks)

    # if repeated plaintext blocks cause repeated ciphertext blocks, unique < total.
    pattern_preserved = (unique_blocks < len(ct_blocks))
    print("Pattern preservation?", "Yes" if pattern_preserved else "No")
    
    # Error propagation
    # Flip 1 bit in the ciphertext and decrypt, then see how many plaintext blocks are affected.
    print("\nError Propagation:")
    ct_tampered = flip_one_bit(ct, index=0, bitmask=0x01)

    # make sure function is called with correct params
    if needs_iv:
        pt_tampered = decrypt_funct(ct_tampered, iv)
        pt_normal = decrypt_funct(ct, iv)
    elif needs_nonce:
        pt_tampered = decrypt_funct(ct_tampered, nonce)
        pt_normal = decrypt_funct(ct, nonce)
    else:
        pt_tampered = decrypt_funct(ct_tampered)
        pt_normal = decrypt_funct(ct)

    # compare differences
    pt_blocks_normal = split_blocks(pt_normal, 16)
    pt_blocks_tampered = split_blocks(pt_tampered, 16)

    diff_blocks = 0
    for b1, b2 in zip(pt_blocks_normal, pt_blocks_tampered):
        if b1 != b2:
            diff_blocks += 1

    print("Blocks changed after 1-bit flip:", diff_blocks, "out of", len(pt_blocks_normal))
    error_propagation = (diff_blocks > 1)
    print("Error propagation?", "Yes" if error_propagation else "No")

    return pattern_preserved, error_propagation

if __name__ == "__main__":
    # Key
    key = get_random_bytes(16)  # AES-128 random key

    # Patterned plaintext (16 byte blocks)
    block = b"secret_plaintext"   # length 16
    plaintext = block * 4         # 4 identical blocks
    print("Plaintext length:", len(plaintext))
    print("Plaintext:", plaintext)

    results = {}

    # ECB 
    results["ECB"] = analyze("ECB", encrypt_ecb, decrypt_ecb)

    # CBC
    results["CBC"] = analyze("CBC", encrypt_cbc, decrypt_cbc, needs_iv=True)

    # CFB
    results["CFB"] = analyze("CFB", encrypt_cfb, decrypt_cfb, needs_iv=True)

    # OFB
    results["OFB"] = analyze("OFB", encrypt_ofb, decrypt_ofb, needs_iv=True)

    # CTR
    results["CTR"] = analyze("CTR", encrypt_ctr, decrypt_ctr, needs_nonce=True)

    print("\n\n\n")
    print("Final Results:")
    print("Mode | Pattern preservation | Error propagation")
    for mode in ["ECB", "CBC", "CFB", "OFB", "CTR"]:
        pp, ep = results[mode]
        print(f"{mode} {'Yes' if pp else 'No'} {'Yes' if ep else 'No'}")
