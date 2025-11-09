import os
import time
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import random


def generate_aes_key():
    return os.urandom(32)  

def aes_encrypt_binary(file_data, key):
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(file_data, AES.block_size))
    return base64.b64encode(cipher.iv + ct_bytes)

def aes_decrypt_binary(enc_data_b64, key):
    enc_data = base64.b64decode(enc_data_b64)
    iv = enc_data[:16]
    ct = enc_data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)

def wabe_encrypt(aes_key, policy):
    encrypted_key = base64.b64encode(aes_key).decode('utf-8')
    return {"encrypted_key": encrypted_key, "policy": policy}

def wabe_decrypt(encrypted_data, user_attributes):
    policy = encrypted_data["policy"]
    encrypted_key = encrypted_data["encrypted_key"]
    
    if check_policy(user_attributes, policy):
        print("AES_KEY request accepted for user")
        return base64.b64decode(encrypted_key)
    else:
        print("AES_KEY request rejected")
        return None

def check_policy(user_attributes, policy):
    attribute_weights = {"role:admin": 3, "department:media": 2, "clearance:high": 5}
    required_attributes = policy.split(" AND ")
    user_weight = sum(attribute_weights.get(attr, 0) for attr in user_attributes)
    required_weight = sum(attribute_weights.get(attr, 0) for attr in required_attributes)
    return user_weight >= required_weight


input_file_path = ""         
encrypted_file_path = "encrypted.bin"
decrypted_file_path = "decrypted_output.xml"


with open(input_file_path, "rb") as f:
    file_data = f.read()

print(f"Original file size: {len(file_data)} bytes")


aes_key = generate_aes_key()
policy = "role:admin AND department:media"
user_attributes = ["role:admin", "department:media"]

start_time = time.time()
encrypted_binary = aes_encrypt_binary(file_data, aes_key)
encrypted_key_data = wabe_encrypt(aes_key, policy)
encryption_time = time.time() - start_time

with open(encrypted_file_path, "wb") as f:
    f.write(encrypted_binary)

start_time = time.time()
decrypted_aes_key = wabe_decrypt(encrypted_key_data, user_attributes)
if decrypted_aes_key:
    decrypted_binary = aes_decrypt_binary(encrypted_binary, decrypted_aes_key)

    with open(decrypted_file_path, "wb") as f:
        f.write(decrypted_binary)

    decryption_time = time.time() - start_time
    print(f"\n✅ Decryption completed.")
else:
    decryption_time = 0
    print(f"\n❌ Decryption failed due to policy mismatch.")

print(f"\nEncryption Time: {encryption_time:.6f} seconds")
print(f"Decryption Time: {decryption_time:.6f} seconds")
print(f"Total Time: {encryption_time + decryption_time:.6f} seconds")
