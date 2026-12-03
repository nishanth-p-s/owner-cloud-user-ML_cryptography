import requests
import numpy as np

import sys
import os
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
from Encryption.encryption_functions import encrypt_payload, decrypt_payload
from Communication.URLS import CLOUD_URL, OWNER_URL, USER_URL


PROTOCOL_VERSION = 1
KEY_SIZE = 32
NONCE_SIZE = 12
REPLAY_WINDOW_SECONDS = 60
MASK32 = 0xffffffff
OAEP_LABEL = b"secure-data-communicator/v1"

from pathlib import Path
import os
import json
from fastapi import HTTPException
import time
import base64
import hashlib
import hmac
import secrets
import sqlite3


CLOUD_PUBLIC_KEY_FILE = "All_Keys/Cloud/cloud_public.txt"
OWNER_PUBLIC_KEY_FILE = "All_Keys/Owner/owner_public.txt"

USER_PUBLIC_KEY_FILE = "All_Keys/User/public.json"
USER_PRIVATE_KEY_FILE = "All_Keys/User/private.json"

def RequestForRegistration(user_info_dict: dict) -> requests.Response:
    """
    Encrypts user registration profile fields dynamically via a secure hybrid cryptographic 
    pipeline before dispatching them over the wire to the Cloud Server.
    Then intercepts and decrypts the encrypted registration response using the temporary int_id key.
    """
    # 1. Dynamically locate and parse the target Cloud Server Public Key text file

    if not Path(CLOUD_PUBLIC_KEY_FILE).exists():
        raise FileNotFoundError(
            "Registration Aborted: Cannot find 'cloud_public.txt'. "
            "Please copy the Cloud Server's public key file into the user directory."
        )
    
    try:
        with open(CLOUD_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            CLOUD_PUBLIC_KEY_STR = f.read().strip()
        parts = CLOUD_PUBLIC_KEY_STR.split(":")
        cloud_pub_key = (int(parts[0]), int(parts[1]))
    except Exception as e:
        raise ValueError(f"Failed to parse target Cloud public key string structure: {e}")

    # 2. Serialize your raw registration user info dictionary into binary format bytes
    serialized_info = json.dumps(user_info_dict).encode("utf-8")
    
    try:
        print(f"[*] Securing registration profile layout metrics for: {user_info_dict.get('name', 'Anonymous')}")
        encrypted_bytes = encrypt_payload(serialized_info, cloud_pub_key)
        base64_ciphertext_str = base64.b64encode(encrypted_bytes).decode('utf-8')

        # 3. Pull this specific mock user's public key metadata to send to the server
        # Uses the temporary loop counter index (int_id) because the permanent server UID is not yet generated
      
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key_metadata = json.load(f)
        
        e_val = int(public_key_metadata["e"])
        n_val = int(public_key_metadata["d"]) # Pulls the modulus parameter mapped to key "d"

        # 4. Construct the unified secure transit envelope
        secure_transit_envelope = {
            "sender": 0, # Tells the cloud to map this back to your user folder
            "version": PROTOCOL_VERSION,
            "timestamp_created": int(time.time()),
            "payload_base64": base64_ciphertext_str,
            "user_e": e_val, # Passed cleanly as an integer parameter to prevent serialization crashes
            "user_n": n_val  # Passed cleanly as an integer parameter to prevent serialization crashes
        }
        
    except Exception as crypto_err:
        raise RuntimeError(f"Cryptographic tracking module tracking fault: {crypto_err}")

    # 5. Fire the protected JSON text packet over the network to the Cloud Server Node
    try:
        response = requests.post(
            f"{CLOUD_URL}/register", 
            json=secure_transit_envelope,  
            timeout=30
        )
        response.raise_for_status()
        server_response = response.json()  # Ingests your return_payload map cleanly
        
        # =====================================================================
        # STEP 6: DECRYPT THE RETURNED REGISTRATION CONFIRMATION PAYLOAD
        # =====================================================================
        # We load the local private key using the temporary loop counter index (int_id)
       
        with open(USER_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
            
        user_private_key = (int(key_data["d"]), int(key_data["n"]))

        try:
            # Isolate the sealed base64 encrypted result tracking string
            base64_ciphertext = server_response["encrypted_result"]
            raw_ciphertext = base64.b64decode(base64_ciphertext)
            
            # Decrypt using your zero-third-party hybrid verification engine
            decrypted_bytes = decrypt_payload(raw_ciphertext, user_private_key)
            final_plaintext_registration_result = json.loads(decrypted_bytes.decode("utf-8"))
            # Property 7: Explicit volatile memory sanitation of transient keys and variables
            del serialized_info, encrypted_bytes, base64_ciphertext_str, secure_transit_envelope
            del user_private_key, raw_ciphertext, decrypted_bytes
        
            return final_plaintext_registration_result

        except Exception as crypto_err:
            raise RuntimeError(f"Pipeline failure unboxing secure registration confirmation data packet: {crypto_err}")

    except requests.exceptions.RequestException as network_err:
        del serialized_info, encrypted_bytes, base64_ciphertext_str, secure_transit_envelope
        raise HTTPException(
            status_code=503,
            detail=f"Registration transmission pipe failure connecting to Cloud Node: {network_err}"
        )


def RequestForRegistrationStatus(user_id: dict):
    
    if not Path(CLOUD_PUBLIC_KEY_FILE).exists():
        raise FileNotFoundError(
            "Status Check Aborted: Cannot locate the 'cloud_public.txt' key component configuration. "
            "Please copy the shareable public key file from the Cloud Server into your active environment."
        )
        
    try:
        with open(CLOUD_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            CLOUD_PUBLIC_KEY_STR = f.read().strip()
        parts = CLOUD_PUBLIC_KEY_STR.split(":")
        cloud_pub_key = (int(parts[0]), int(parts[1]))
    except Exception as e:
        raise ValueError(f"Failed to parse target Cloud public key string structure: {e}")

    serialized_id = json.dumps(user_id).encode("utf-8")

    try:
    
        
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key_metadata = json.load(f)
            
        e_val = int(public_key_metadata["e"])
        n_val = int(public_key_metadata["d"]) # Pulls the modulus parameter mapped to key "d"
        user_pub_key = (e_val, n_val)
        
    except Exception as path_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Status query completed, but client public credentials could not be loaded for returns: {path_err}"
        )


    try:
        encrypted_bytes = encrypt_payload(serialized_id, cloud_pub_key)
        
        base64_ciphertext_str = base64.b64encode(encrypted_bytes).decode('utf-8')
        
        secure_transit_envelope = {
            "sender": "client_status_check_node",
            "version": PROTOCOL_VERSION,
            "timestamp_created": int(time.time()),
            "payload_base64": base64_ciphertext_str,
            "pk": user_pub_key
        }
        
    except Exception as crypto_err:
        raise RuntimeError(f"Cryptographic tracking module status query fault: {crypto_err}")

    try:
        response = requests.post(
            f"{CLOUD_URL}/registration_status", 
            json=secure_transit_envelope,  
            timeout=30
        )
        
        response.raise_for_status()
        server_response = response.json()
        
        # =====================================================================
        # USER SIDE: DECRYPT TARGETED STATUS RESPONSE
        # =====================================================================
        # Load the private key using the temporary loop counter index (int_id)
        with open(USER_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        user_private_key = (int(key_data["d"]), int(key_data["n"]))

        try:
            # Extract and decode the base64 ciphertext response string from the server
            base64_ciphertext = server_response["encrypted_result"]
            raw_ciphertext = base64.b64decode(base64_ciphertext)
            
            # Decrypt using the User's unique Private Key registers
            decrypted_bytes = decrypt_payload(raw_ciphertext, user_private_key)
            final_plaintext_status_result = json.loads(decrypted_bytes.decode("utf-8"))
            
            print(f"[✔] Status Check Complete. Detail: {final_plaintext_status_result['detail']}")
            
            # Property 7: Explicit volatile memory sanitation
            del serialized_id, encrypted_bytes, base64_ciphertext_str, secure_transit_envelope
            del user_private_key, raw_ciphertext, decrypted_bytes
            
         
            return final_plaintext_status_result

        except Exception as crypto_err:
            raise RuntimeError(f"Pipeline failure unboxing status response payload: {crypto_err}")

    except requests.exceptions.RequestException as network_err:
        raise HTTPException(
            status_code=503,
            detail=f"Status transmission pipe failure connecting to Cloud Node: {network_err}"
        )

def RequestForLogin(auth: dict):

    if not Path(CLOUD_PUBLIC_KEY_FILE).exists():
        raise FileNotFoundError(
            "Login Aborted: Cannot locate the 'cloud_public.txt' key component configuration. "
            "Please copy the shareable public key file from the Cloud Server into your active environment."
        )
        
    try:
        with open(CLOUD_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            CLOUD_PUBLIC_KEY_STR = f.read().strip()
        parts = CLOUD_PUBLIC_KEY_STR.split(":")
        cloud_pub_key = (int(parts[0]), int(parts[1]))
    except Exception as e:
        raise ValueError(f"Failed to parse target Cloud public key string structure: {e}")
    
    try:
        UID = str(auth["UID"])
    except KeyError:
        raise ValueError("Login Aborted: Missing required 'UID' key parameter inside input dictionary.")

    auth["sender"] = UID
    serialized_auth = json.dumps(auth).encode("utf-8")

    try:
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key_metadata = json.load(f)
            
        e_val = int(public_key_metadata["e"])
        n_val = int(public_key_metadata["d"]) # Pulls the modulus parameter mapped to key "d"
        user_pub_key = (e_val, n_val)
        
    except Exception as path_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Status query completed, but client public credentials could not be loaded for returns: {path_err}"
        )

    try:
        encrypted_bytes = encrypt_payload(serialized_auth, cloud_pub_key)
        
        base64_ciphertext_str = base64.b64encode(encrypted_bytes).decode('utf-8')
        
        secure_transit_envelope = {
            "sender": "client_login_node",
            "version": PROTOCOL_VERSION,
            "timestamp_created": int(time.time()),
            "payload_base64": base64_ciphertext_str,
            "pk": user_pub_key
        }
        
    except Exception as crypto_err:
        raise RuntimeError(f"Cryptographic tracking module login payload fault: {crypto_err}")

    
    try:
        response = requests.post(
            f"{CLOUD_URL}/login", 
            json=secure_transit_envelope,  # Dispatches safe application/json context maps
            timeout=30
        )
        
        if response.status_code == 200:
            server_response = response.json() # Ingests your return_payload map cleanly
            
       
            with open(USER_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
                key_data = json.load(f)
                
            # Reconstruct the user's secret tuple coordinates (d and n)
            user_private_key = (int(key_data["d"]), int(key_data["n"]))

            try:
                # 2. Isolate the sealed base64 encrypted result tracking string
                base64_ciphertext = server_response["encrypted_result"]
                raw_ciphertext = base64.b64decode(base64_ciphertext)
                
                # 3. Decrypt using your zero-third-party hybrid verification engine
                decrypted_bytes = decrypt_payload(raw_ciphertext, user_private_key)
                final_plaintext_login_result = json.loads(decrypted_bytes.decode("utf-8"))
                
                # 4. Safely verify status parameters out of the unboxed dictionary
                if final_plaintext_login_result.get("detail") == "Login successful":
                    print(f"[✔] Access granted! Secure verification confirmed for UID: {final_plaintext_login_result['UID']}")
                
                # Property 7: Explicit volatile memory sanitation ahead of exit paths
                del serialized_auth, encrypted_bytes, base64_ciphertext_str, secure_transit_envelope
                del user_private_key, raw_ciphertext, decrypted_bytes
                
                # Return the clean plaintext response back to your loop configurations
                return final_plaintext_login_result

            except Exception as crypto_err:
                raise RuntimeError(f"Pipeline failure unboxing secure login data packet: {crypto_err}")
                
        else:
            raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get(
                        "detail",
                        "Login failed"
                    )
                )

    except requests.exceptions.RequestException as network_err:
        raise HTTPException(
            status_code=503,
            detail=f"Login transmission pipe failure connecting to Cloud Node: {network_err}"
        )

  
def RequestForQuery(X, cloud_session) -> dict:
    
    if not Path(CLOUD_PUBLIC_KEY_FILE).exists():
        raise FileNotFoundError(
            "Query Aborted: Cannot locate the 'cloud_public.txt' key component configuration. "
            "Please copy the shareable public key file from the Cloud Server into your active environment."
        )
        
    try:
        with open(CLOUD_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            CLOUD_PUBLIC_KEY_STR = f.read().strip()
        parts = CLOUD_PUBLIC_KEY_STR.split(":")
        cloud_pub_key = (int(parts[0]), int(parts[1]))
    except Exception as e:
        raise ValueError(f"Failed to parse target Cloud public key string structure: {e}")
    
    try:
        
        
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key_metadata = json.load(f)
            
        e_val = int(public_key_metadata["e"])
        n_val = int(public_key_metadata["d"]) # Pulls the modulus parameter mapped to key "d"
        user_pub_key = (e_val, n_val)
        
    except Exception as path_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Status query completed, but client public credentials could not be loaded for returns: {path_err}"
        )

    query_data = {"X": X}
    serialized_query = json.dumps(query_data).encode("utf-8")

    try:
        print("[*] Securing analytical processing query matrices...")
        encrypted_bytes = encrypt_payload(serialized_query, cloud_pub_key)
        
        base64_ciphertext_str = base64.b64encode(encrypted_bytes).decode('utf-8')
        
        secure_transit_envelope = {
            "sender": "client_query_processing_node",
            "version": PROTOCOL_VERSION,
            "timestamp_created": int(time.time()),
            "payload_base64": base64_ciphertext_str,
            "pk": user_pub_key
        }
        
    except Exception as crypto_err:
        raise RuntimeError(f"Cryptographic tracking module query payload fault: {crypto_err}")

    try:
        print("Sending to Cloud")
        response = cloud_session.post(
            f"{CLOUD_URL}/query", 
            json=secure_transit_envelope, 
            timeout=60                    
        )
        response.raise_for_status()
        server_response_payload = response.json()
        print(f"Recieved file: {server_response_payload["encrypted_result"][:5]}.....")
        #private_key_path = "private.json"
        
        with open(USER_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
            
        user_private_key = (int(key_data["d"]), int(key_data["n"]))

        try:
            base64_ciphertext = server_response_payload["encrypted_result"]
            raw_ciphertext = base64.b64decode(base64_ciphertext)
            
            decrypted_bytes = decrypt_payload(raw_ciphertext, user_private_key)
            unwrapped_result = json.loads(decrypted_bytes.decode("utf-8"))
            
            del serialized_query, encrypted_bytes, base64_ciphertext_str, secure_transit_envelope
            del query_data, user_private_key, raw_ciphertext, decrypted_bytes
            
            return unwrapped_result["prediction"]

        except Exception as crypto_err:
            raise RuntimeError(f"Pipeline failure unboxing targeted query result matrix text block: {crypto_err}")

    except requests.exceptions.RequestException as network_err:
        raise HTTPException(
            status_code=503,
            detail=f"Query transmission pipe failure connecting to Cloud Node: {network_err}"
        )

   

## Additional code :: 

def SubmitFeedback(feedback: str, X, y, cloud_session):
    '''
    response = cloud_session.post(
        f"{CLOUD_URL}/submit_feedback",

        # If possible, do something like: encrypt(feedback), encrypt(UID), encrypt(X)


        json = {
            "feedback":feedback,
             "X": np.asarray(X).tolist(),
            "y": np.asarray(y, dtype=str).tolist()
            }
    )

    result = response.json()
    return result
    '''
    """
        Encrypts the feedback for the Cloud, sends it, and returns the decrypted reply.
        cloud_session must already carry the user's "Authorization: Bearer <token>" header.
        """
    try:
        with open(CLOUD_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            parts = f.read().strip().split(":")
        cloud_pub_key = (int(parts[0]), int(parts[1]))
    except Exception as e:
        raise ValueError(f"Failed to load the Cloud public key: {e}")

    try:
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key_metadata = json.load(f)
        # The modulus is stored under key "d" in public.json, as in the other requests
        user_pub_key = (int(public_key_metadata["e"]), int(public_key_metadata["d"]))
    except Exception as path_err:
        raise HTTPException(
            status_code=500,
            detail=f"Client public credentials could not be loaded: {path_err}"
        )

    feedback_data = {
        "feedback": feedback,
        "X": np.asarray(X).tolist(),
        "y": np.asarray(y, dtype=str).tolist()
    }

    try:
        encrypted_bytes = encrypt_payload(json.dumps(feedback_data).encode("utf-8"), cloud_pub_key)
        secure_transit_envelope = {
            "sender": "client_feedback_node",
            "version": PROTOCOL_VERSION,
            "timestamp_created": int(time.time()),
            "payload_base64": base64.b64encode(encrypted_bytes).decode("utf-8"),
            "pk": user_pub_key
        }
    except Exception as crypto_err:
        raise RuntimeError(f"Cryptographic module feedback payload fault: {crypto_err}")

    try:
        print("Submitting feedback")
        print("Cloud session headers")
        print(cloud_session.headers)
        response = cloud_session.post(
            f"{CLOUD_URL}/submit_feedback",
            json=secure_transit_envelope,
            timeout=60
        )
        print(response.json())
    except requests.exceptions.RequestException as network_err:
        raise HTTPException(
            status_code=503,
            detail=f"Feedback transmission failure connecting to Cloud Node: {network_err}"
        )

    if response.status_code != 200:
        try:
            detail = response.json().get("detail", "Feedback failed")
        except ValueError:
            detail = response.text or "Feedback failed"
        raise HTTPException(status_code=response.status_code, detail=detail)

    try:
        with open(USER_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        user_private_key = (int(key_data["d"]), int(key_data["n"]))

        raw_ciphertext = base64.b64decode(response.json()["encrypted_result"])
        decrypted_bytes = decrypt_payload(raw_ciphertext, user_private_key)
        return json.loads(decrypted_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise RuntimeError(f"Pipeline failure unboxing feedback confirmation: {crypto_err}")