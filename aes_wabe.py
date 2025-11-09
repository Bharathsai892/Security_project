import time
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64
import json
import random

def generate_aes_key():
    return os.urandom(32)  

def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(data.encode(), AES.block_size))
    return base64.b64encode(cipher.iv + ct_bytes).decode('utf-8')

def aes_decrypt(enc_data, key):
    enc_data = base64.b64decode(enc_data)
    iv = enc_data[:16]
    ct = enc_data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode()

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
        return 

def check_policy(user_attributes, policy):
    attribute_weights = {"role:admin": 3, "department:finance": 2, "clearance:high": 5}
    required_attributes = policy.split(" AND ")
    user_weight = sum(attribute_weights.get(attr, 0) for attr in user_attributes)
    required_weight = sum(attribute_weights.get(attr, 0) for attr in required_attributes)
    return user_weight >= required_weight  


data = {
    "name": "Alice",
    "card": "1234-5678-9012-3456",
    "amount": "500",
    "transactions": [
        {"id": i, "merchant": f"Store_{i}", "amount": random.randint(10, 500), "date": "2025-02-28"}
        for i in range(500000)  
    ]
}

structured_data = json.dumps(data, indent=2)  


print("Size of structured data:", len(structured_data.encode()), "bytes")


aes_key = generate_aes_key()
policy = "role:admin AND department:finance"  
user_attributes1 = ["role:admin", "department:finance"]  

encryption_start = time.time()
encrypted_data = aes_encrypt(structured_data, aes_key)
encrypted_key_data = wabe_encrypt(aes_key, policy)
encryption_end = time.time()

decryption_start = time.time()
decrypted_aes_key = wabe_decrypt(encrypted_key_data, user_attributes1)
decrypted_data = aes_decrypt(encrypted_data, decrypted_aes_key)
decryption_end = time.time()

encryption_time=encryption_end - encryption_start
decryption_time=decryption_end - decryption_start

print(f"Encryption Time: {encryption_end - encryption_start:.6f} seconds")
print(f"Decryption Time: {decryption_end - decryption_start:.6f} seconds")
print(f"Total time for implementation: {encryption_time+decryption_time:.6f} seconds")

