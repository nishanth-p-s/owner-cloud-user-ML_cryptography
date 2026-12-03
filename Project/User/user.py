from user_requests import RequestForLogin, RequestForQuery, RequestForRegistration, RequestForRegistrationStatus
import numpy as np
import json
from pathlib import Path
import os
import requests
from fake_user_creation import update_fake_users, create_fake_users

import hashlib
import hmac
import time

import sqlite3
import base64
import secrets

PROTOCOL_VERSION = 1
KEY_SIZE = 32
NONCE_SIZE = 12
REPLAY_WINDOW_SECONDS = 60
MASK32 = 0xffffffff
OAEP_LABEL = b"secure-data-communicator/v1"

ACCESS_TOKEN = None
cloud_session = requests.Session()

# Key values
# UID; user id
# password; password


def is_probable_prime(n, rounds=40):
    if n < 2: return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0: return n == p
    d, s = n - 1, 0
    while d % 2 == 0: s += 1; d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True

def generate_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p): return p

def generate_rsa_keys(bits=2048):
    p, q = generate_prime(bits // 2), generate_prime(bits - bits // 2)
    while p == q: q = generate_prime(bits - bits // 2)
    n, phi = p * q, (p - 1) * (q - 1)
    return (65537, n), (pow(65537, -1, phi), n)

def mgf1(seed, length):
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(output[:length])

def rsa_oaep_encrypt(message, public_key, label=OAEP_LABEL):
    e, n = public_key
    k = (n.bit_length() + 7) // 8
    hlen = 32
    if len(message) > k - 2 * hlen - 2:
        raise ValueError("Message too long for RSA-OAEP")
    db = hashlib.sha256(label).digest() + b"\x00" * (k - len(message) - 2 * hlen - 2) + b"\x01" + message
    seed = secrets.token_bytes(hlen)
    masked_db = bytes(x ^ y for x, y in zip(db, mgf1(seed, k - hlen - 1)))
    masked_seed = bytes(x ^ y for x, y in zip(seed, mgf1(masked_db, hlen)))
    encoded = b"\x00" + masked_seed + masked_db
    m = int.from_bytes(encoded, "big")
    if m >= n:
        raise ValueError("Invalid OAEP encoded message")
    return pow(m, e, n).to_bytes(k, "big")

def rsa_oaep_decrypt(ciphertext, private_key, label=OAEP_LABEL):
    d, n = private_key
    k = (n.bit_length() + 7) // 8
    hlen = 32
    if len(ciphertext) != k or int.from_bytes(ciphertext, "big") >= n:
        raise ValueError("Invalid RSA ciphertext")
    encoded = pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes(k, "big")
    y, masked_seed, masked_db = encoded[0], encoded[1:1 + hlen], encoded[1 + hlen:]
    seed = bytes(x ^ y for x, y in zip(masked_seed, mgf1(masked_db, hlen)))
    db = bytes(x ^ y for x, y in zip(masked_db, mgf1(seed, k - hlen - 1)))
    label_hash = hashlib.sha256(label).digest()
    rest = db[hlen:]
    separator = rest.find(b"\x01")
    invalid = y != 0 or not hmac.compare_digest(db[:hlen], label_hash)
    invalid = invalid or separator < 0 or any(b != 0 for b in rest[:max(separator, 0)])
    if invalid:
        raise ValueError("RSA-OAEP decryption failed")
    return rest[separator + 1:]

def hkdf_sha256(secret, salt, info, length=KEY_SIZE):
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    output, previous, counter = bytearray(), b"", 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])

def rotl32(x, n):
    return ((x << n) & MASK32) | (x >> (32 - n))

def quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 7)

def chacha20_block(key, counter, nonce):
    constants = b"expand 32-byte k"
    state = [int.from_bytes(constants[i:i+4], "little") for i in range(0, 16, 4)]
    state += [int.from_bytes(key[i:i+4], "little") for i in range(0, 32, 4)]
    state += [counter] + [int.from_bytes(nonce[i:i+4], "little") for i in range(0, 12, 4)]
    working = state.copy()
    for _ in range(10):
        quarter_round(working, 0, 4, 8, 12); quarter_round(working, 1, 5, 9, 13)
        quarter_round(working, 2, 6, 10, 14); quarter_round(working, 3, 7, 11, 15)
        quarter_round(working, 0, 5, 10, 15); quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7, 8, 13); quarter_round(working, 3, 4, 9, 14)
    return b"".join(((working[i] + state[i]) & MASK32).to_bytes(4, "little") for i in range(16))

def chacha20_xor(key, nonce, data, counter=1):
    result = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter, nonce)
        chunk = data[offset:offset+64]
        result.extend(a ^ b for a, b in zip(chunk, block))
        counter += 1
    return bytes(result)


def claim_packet_once(packet, database_path="anti_replay.sqlite3"):
    digest = hashlib.sha256(packet).digest()
    now = int(time.time())
    with sqlite3.connect(database_path, timeout=10) as db:
        db.execute("CREATE TABLE IF NOT EXISTS accepted_packets (digest BLOB PRIMARY KEY, accepted_at INTEGER NOT NULL)")
        db.execute("DELETE FROM accepted_packets WHERE accepted_at < ?", (now - REPLAY_WINDOW_SECONDS,))
        try:
            db.execute("INSERT INTO accepted_packets VALUES (?, ?)", (digest, now))
        except sqlite3.IntegrityError as exc:
            raise ValueError("Replay attack validation failure: packet already used.") from exc

def encrypt_payload(data_bytes, target_pub_key):
    master_secret = secrets.token_bytes(KEY_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    
    encapsulated_key = rsa_oaep_encrypt(master_secret, target_pub_key)
    enc_key = hkdf_sha256(master_secret, nonce, b"secure-data-communicator/v1/encryption")
    mac_key = hkdf_sha256(master_secret, nonce, b"secure-data-communicator/v1/authentication")
    
    plaintext = int(time.time()).to_bytes(8, "big") + data_bytes
    ciphertext = chacha20_xor(enc_key, nonce, plaintext)
    
    header = bytes([PROTOCOL_VERSION]) + len(encapsulated_key).to_bytes(2, "big") + encapsulated_key + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    
    del master_secret, enc_key, mac_key, plaintext
    return header + tag + ciphertext

def decrypt_payload(packet, own_priv_key):
    if len(packet) < 3 or packet[0] != PROTOCOL_VERSION:
        raise ValueError("Unsupported or malformed protocol format")
    key_len = int.from_bytes(packet[1:3], "big")
    
    header_end = 3 + key_len + NONCE_SIZE
    encapsulated_key = packet[3:3+key_len]
    nonce = packet[3+key_len:header_end]
    tag = packet[header_end:header_end+32]
    ciphertext = packet[header_end+32:]
    header = packet[:header_end]
    
    master_secret = rsa_oaep_decrypt(encapsulated_key, own_priv_key)
    enc_key = hkdf_sha256(master_secret, nonce, b"secure-data-communicator/v1/encryption")
    mac_key = hkdf_sha256(master_secret, nonce, b"secure-data-communicator/v1/authentication")
    
    if not hmac.compare_digest(hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest(), tag):
        raise ValueError("Data altered in transit: integrity tag verification failed.")
        
    plaintext = chacha20_xor(enc_key, nonce, ciphertext)
    del master_secret, enc_key, mac_key
    
    timestamp = int.from_bytes(plaintext[:8], "big")
    if abs(int(time.time()) - timestamp) > REPLAY_WINDOW_SECONDS:
        raise ValueError("Security violation: Packed message timestamp has expired.")
        
    claim_packet_once(packet)
    return plaintext[8:]


def encrypt_file(source_file_path: str, pk_input: str, from_where: str = "string") -> bytes:
    if not os.path.exists(source_file_path):
        raise FileNotFoundError(f"Source file '{source_file_path}' not found.")
    if from_where == "file":
        with open(pk_input, "r", encoding="utf-8") as f:
            pk_data = json.load(f)
        target_pub_key = (int(pk_data["e"]), int(pk_data["n"]))
    else:
        parts = pk_input.strip().split(":")
        target_pub_key = (int(parts[0]), int(parts[1]))
        
    with open(source_file_path, "rb") as f:
        file_bytes = f.read()
    return encrypt_payload(file_bytes, target_pub_key)

def decrypt_file_bytes(packet_bytes: bytes, private_key_file_path: str) -> bytes:
    with open(private_key_file_path, "r", encoding="utf-8") as f:
        key_data = json.load(f)
    own_priv_key = (int(key_data["d"]), int(key_data["n"]))
    return decrypt_payload(packet_bytes, own_priv_key)



# Key values
# UID; user id
# password; password
# create_fake_users()

DIR = Path("Project/User")
filename = "fake_user_data.json"
fake_user_data_file = os.path.join(DIR, filename)
USER_KEYS_DIR = DIR / "user_keys"
USER_KEYS_DIR.mkdir(parents=True,exist_ok=True)
def create_keys():
    with open(fake_user_data_file, "r") as file:
        fake_users_data = json.load(file)
        
    for int_id in fake_users_data:
        id = str(int_id)
        test_user = fake_users_data[id]["name"]
        test_user_data = fake_users_data[id]
        print(test_user)

        

        pub_key, priv_key = generate_rsa_keys()

        private_key_filename = os.path.join(USER_KEYS_DIR, f"private.json")
        with open(private_key_filename, "w", encoding="utf-8") as f:
            json.dump({"d": priv_key[0], "n": priv_key[1]}, f, indent=4)

        pk_string = f"{pub_key[0]}:{pub_key[1]}"
        public_key_json_data = {
            "sender": f"{int_id}",
            "e": pub_key[0],
            "d": pub_key[1] # <--- Server looks up this exact key name!
        }
        pub_filename = os.path.join('Project/User', f"public.json")
        
        try:
            with open(pub_filename, "w", encoding="utf-8") as json_file:
                json.dump(public_key_json_data, json_file, indent=4)
            
        except IOError as write_error:
            print(f"[✘] Disk I/O Failure: Unable to write public key file: {write_error}")
        update_fake_users(int_id, {
            "public_key": pk_string,
            "private_key_path": private_key_filename
        })
        break

    # Login
auth = {
    "UID": "78277",
    "password": "nish@61#*"
}



# Select 4 EEG windows for testing
def query_execute_toy():
    USER_DIR = os.path.join(DIR,"portable_test_data")

    X = np.load(f"{USER_DIR}/X.npy", mmap_mode="r")
    y = np.load(f"{USER_DIR}/y.npy", mmap_mode="r")

    print("User dataset shape:", X.shape)
    print("User labels shape:", y.shape)
    RequestForLogin(auth, cloud_session)
    number_of_queries = 4

    for i in range(number_of_queries):

        print(f"\n========== QUERY {i+1} ==========")

        # Extract one EEG window
        X_sample = X[i]

        # Send to Cloud
        result = RequestForQuery(
            X_sample.tolist(),
            cloud_session
        )

        print("Actual sleep stage:", y[i])
        print("Cloud prediction:", result)




