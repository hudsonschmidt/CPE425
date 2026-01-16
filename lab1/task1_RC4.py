from Crypto.Cipher import ARC4
import time

def encrypt(message: bytes, key: bytes) -> bytes:
    rc4 = ARC4.new(key)
    ciphertext = rc4.encrypt(message)
    return ciphertext

def crack(ciphertext: bytes):
    # Know:
    #  - Ciphertext
    #  - Key size (40 bits)
    #  - Algorithm (RC4)

    print("Starting brute-force key search...")
    start_time = time.time()

    for i in range(256**5 - 1, -1, -1):  # FF FF FF FF FF down to 00 00 00 00 00
        key = i.to_bytes(5, 'big')
        rc4 = ARC4.new(key)
        try:
            plaintext = rc4.decrypt(ciphertext)
            if b"lab" in plaintext:
                print("Found key:", key.hex())
                print("Plaintext:", plaintext)

                end_time = time.time()
                print("Brute-force search completed in ", end_time - start_time, " seconds.")
                return
        except ValueError:
            continue


if __name__ == "__main__":
    data = b"this is the wireless security lab"

    # RC4 key is 40-bit 1s -> 5 bytes of 0xFF
    key = b"\xFF" * 5  # 40-bit key
    ciphertext = encrypt(data, key)

    # Because the key is only 40 bits, it is feasible to brute-force all possible keys (2^40 = 1,099,511,627,776 keys).
    # A brute-force approach would involve trying every possible 40-bit key until the correct plaintext is found.
    # This can be optimized using techniques like dictionary attacks or known-plaintext attacks if any part of the plaintext is known.
    
    crack(ciphertext)

