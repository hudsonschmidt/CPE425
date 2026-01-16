from Crypto.Cipher import AES
import time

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

def encrypt(message: bytes, key: bytes):
    padded = pkcs7_pad(message, 16) # 16 byte blocks
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher.encrypt(padded)
    return ciphertext

def crack(ciphertext: bytes):
    # Know:
    #  - Ciphertext
    #  - Key size (128 bits)
    #  - Algorithm (AES-ECB)

    print("\nStarting brute-force key search...")
    start_time = time.time()

    for i in range(256**16 - 1, -1, -1):  # FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF down to 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        key = i.to_bytes(16, 'big')
        cipher = AES.new(key, AES.MODE_ECB)
        try:
            plaintext = pkcs7_unpad(cipher.decrypt(ciphertext), 16)
            if b"lab" in plaintext:
                print("Found key:", key.hex())
                print("Plaintext:", plaintext)

                end_time = time.time()
                print("Brute-force search completed in ", end_time - start_time, " seconds.")
                return
        except ValueError:
            continue
    

if __name__ == "__main__":    
    # AES - ECB
    # I picked ECB because it is simplest of the AES modes. 
    key = b"\xFF" * 16 # AES-128 key of 16 1s
    data = b"this is the wireless security lab"
    ciphertext = encrypt(data, key)

    # Normal AES-128 can not be brute forced as there are 2^128 possible keys, but with the simple key it is possible.
    # However, the vulnerability in ECB is its pattern preservation, not key or plaintext recovery.
    # For example, the padding size and and content length can be inferred through finding repeated blocks.

    print(encrypt(b"AAAAAAAAAAAAAAA", key).hex())  # 15 As                # 2b06b07007e65faf02eb8fe263678ed8
    print(encrypt(b"AAAAAAAAAAAAAAAA", key).hex()) # 16 As                # 2f2834c340803fe776443080596c644084e81419142981d9aea7a5789867bbb5
    # Padding (16 bytes / full block) = 84e81419142981d9aea7a5789867bbb5
    
    padding = b"\x10" * 16
    print(encrypt(padding, key).hex()) # 84e81419142981d9aea7a5789867bbb5 84e81419142981d9aea7a5789867bbb5
    
    print(ciphertext.hex()) # 6357479a37b7dd6ad82372ec9883a45d 89349e26d02b9374a053e9e7829a7002 63bad536a62ea6371f48eed28a3c7075
    # Shows 3 non-repeating blocks, showing that the original message was less than 48 bytes (3 blocks)
    
    # But because the key is simple, we can brute-force it.
    crack(ciphertext)
