import requests
from fastapi import FastAPI, UploadFile, File, HTTPException, Header, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
from cloud_nn import SimpleModel, run_model
import json
import os
import torch
from utils import (preprocess, 
                   inv_dict, 
                   get_current_user_data, 
                   save_user_data, 
                   save_user_requests, 
                   get_pending_user_requests, 
                   remove_from_pending_requests_data, 
                   remove_from_user_data, 
                   get_rejected_user_requests_data, 
                   get_current_user,
                   save_feedback)
import numpy as np
import copy
from request_classes import UserLoginRequest, UserRegistrationRequest
import secrets
from verifications import verify_owner
import io

import jwt
import base64, hmac, hashlib, time, sqlite3
from datetime import datetime, timedelta, timezone
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials



import sys
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
from Encryption.encryption_functions import encrypt_payload, decrypt_payload
from Communication.URLS import CLOUD_URL, OWNER_URL, USER_URL


#SECRET_KEY_ = os.environ["JWT_SECRET_KEY"] # We should use this one we set up our env 
SECRET_KEY = "4ad19ce7161db81e249e57d148c2eef0679b7d9c1383951c17713c855c1a5719"

OWNER_PUBLIC_KEY_FILE = "All_Keys/Owner/owner_public.txt"
USER_PUBLIC_KEY_FILE = "All_Keys/User/public.json"

CLOUD_PUBLIC_KEY_FILE = "All_Keys/Cloud/cloud_public.txt"
CLOUD_PRIVATE_KEY_FILE = "All_Keys/Cloud/cloud_private.json"




ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

PROTOCOL_VERSION = 1
KEY_SIZE = 32
NONCE_SIZE = 12
REPLAY_WINDOW_SECONDS = 60
MASK32 = 0xffffffff
OAEP_LABEL = b"secure-data-communicator/v1"

MODEL_DIR = Path("deployed_model")
MODEL_DIR.mkdir(exist_ok=True)

CLOUD_USER_DATA_DIR = "cloud_user_data"
if not os.path.exists(CLOUD_USER_DATA_DIR):
    os.makedirs(CLOUD_USER_DATA_DIR)


USER_DATA_FILE = "user_data.json"
CLOUD_USER_DATA_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,USER_DATA_FILE)

USER_REQUEST_FILE = "user_requests.json"
CLOUD_USER_REQUEST_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,USER_REQUEST_FILE)


REJECTED_USER_REQUESTS_FILE = "rejected_user_requests.json" # Might use later to store rejected user_requests, so that pending_user_requests.json file can be free
CLOUD_REJECTED_USER_REQUEST_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,REJECTED_USER_REQUESTS_FILE)

### NOTE: In this script, we are using cloud_user_data variable, instead open the file everytime you need it, because that way, the code will run on the latest file




MODEL_DIR = Path("deployed_model")
MODEL_DIR.mkdir(exist_ok=True)

CLOUD_USER_DATA_DIR = "cloud_user_data"
if not os.path.exists(CLOUD_USER_DATA_DIR):
    os.makedirs(CLOUD_USER_DATA_DIR)


USER_DATA_FILE = "user_data.json"
CLOUD_USER_DATA_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,USER_DATA_FILE)

USER_REQUEST_FILE = "user_requests.json"
CLOUD_USER_REQUEST_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,USER_REQUEST_FILE)

REJECTED_USER_REQUESTS_FILE = "rejected_user_requests.json" # Might use later to store rejected user_requests, so that pending_user_requests.json file can be free
CLOUD_REJECTED_USER_REQUEST_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR,REJECTED_USER_REQUESTS_FILE)

CLOUD_DB = "cloud.db"
CLOUD_DB_FILEPATH = os.path.join(CLOUD_USER_DATA_DIR, CLOUD_DB)

FRONTEND_PORTS = [
    "http://localhost:5500",
    "http://127.0.0.1:5500"
]

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_PORTS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/deploy")
async def UpdateModel(
    request: Request,
    model_packet: UploadFile = File(...),
    config_packet: UploadFile = File(...),
    
):
    if not verify_owner(dict(request.headers)):
        raise HTTPException(401, "Unauthorized activity")
    if model_packet.filename != "payload_model_transit.json":
        raise HTTPException(400, "Invalid model filename")

    if config_packet.filename != "payload_config_transit.json":
        raise HTTPException(400, "Invalid config filename")

    model_packet_bytes = await model_packet.read()
    config_packet_bytes = await config_packet.read()

    if not model_packet_bytes or not config_packet_bytes:
        raise HTTPException(status_code=400, detail="Empty packet wrapper bytes received")

    try:
        # Dynamically locate the exact absolute folder path where cloud_app.py is sitting
        # This will resolve automatically to: /Users/tharshanakarthika/Downloads/Project_V3/Cloud/
        """CLOUD_DIR = Path(__file__).resolve().parent
        absolute_key_path = CLOUD_DIR / "cloud_private.json"""
        
        
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
            
        # Parse the JSON fields directly into numerical integer inputs
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
        print("[*] Cloud Private Key successfully parsed into mathematical registers.")
        
    except FileNotFoundError:
        raise HTTPException(
            status_code=500, 
            detail=f"Configuration Error: 'cloud_private.json' was not found at expected path: {CLOUD_PRIVATE_KEY_FILE}"
        )
    except KeyError as k_err:
        raise HTTPException(
            status_code=500, 
            detail=f"JSON Parse Error: Expected string identifier {k_err} was missing inside your json file structure."
        )
    except Exception as key_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Cloud internal failure loading private parameters: {str(key_err)}"
        )

    
    model_json_wrapper = json.loads(model_packet_bytes.decode("utf-8"))
    encrypted_model_ciphertext = base64.b64decode(model_json_wrapper["payload_base64"])
    print("trying to decrytp")
    # Pass raw binary packet directly to your secure verification engine
    decrypted_model_bytes = decrypt_payload(encrypted_model_ciphertext, cloud_private_key)
    print("model succesfully decrypted")
    # Write clean plaintext file back to target environment paths
    (MODEL_DIR / "sleep_model.pth").write_bytes(decrypted_model_bytes)
    
    """except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Model validation / Decryption failure: {crypto_err}")
    """

    try:
        config_json_wrapper = json.loads(config_packet_bytes.decode("utf-8"))
        encrypted_config_ciphertext = base64.b64decode(config_json_wrapper["payload_base64"])
        
        # Pass raw binary packet directly to your secure verification engine
        decrypted_config_bytes = decrypt_payload(encrypted_config_ciphertext, cloud_private_key)
        
        # Write clean plaintext file back to target environment paths
        (MODEL_DIR / "model_config.json").write_bytes(decrypted_config_bytes)
        
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Config validation / Decryption failure: {crypto_err}")

    (MODEL_DIR / "sleep_model.pth").write_bytes(decrypted_model_bytes)
    (MODEL_DIR / "model_config.json").write_bytes(decrypted_config_bytes)


    return {"message": "Model files received"}


	


"""
@app.post("/deploy")
async def UpdateModel(
    request: Request,
    model_file: UploadFile = File(...),
    config_file: UploadFile = File(...),
    
):
    if not verify_owner(dict(request.headers)):
        raise HTTPException(401, "Unauthorized activity")
    if model_file.filename != "sleep_model.pth":
        raise HTTPException(400, "Invalid model filename")

    if config_file.filename != "model_config.json":
        raise HTTPException(400, "Invalid config filename")

    model_bytes = await model_file.read()
    config_bytes = await config_file.read()

    if not model_bytes or not config_bytes:
        raise HTTPException(400, "Empty file received")

    (MODEL_DIR / "sleep_model.pth").write_bytes(model_bytes)
    (MODEL_DIR / "model_config.json").write_bytes(config_bytes)

    
    return {"message": "Model files received"}
"""

@app.post("/query")
def Query(data: dict):

    if "payload_base64" not in data:
        raise HTTPException(status_code=400, detail="Malformed query payload envelope: Missing encrypted data fields.")
        
    if data.get("version") != PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")
    
    
    


    try:
        CLOUD_DIR = Path(__file__).resolve().parent
        absolute_key_path = CLOUD_DIR / "cloud_private.json"
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")
    try:
        raw_ciphertext_bytes = base64.b64decode(data["payload_base64"])
        
        decrypted_query_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        
        plaintext_data = json.loads(decrypted_query_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic verification rejected: {crypto_err}")
    print("Decryption Done")
    X = plaintext_data["X"] 
    model_config_file_path = f"{MODEL_DIR}/model_config.json"
    with open(model_config_file_path,"r",encoding="utf-8") as file:
        model_config = json.load(file)
    X = preprocess(X, model_config)

    # Reproduce the model using the model_file, model_config and evaluate the ouput for X
    model_file_path = f"{MODEL_DIR}/sleep_model.pth"
    result = run_model(X, model_file_path, model_config)

   
    try:
            with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
                    user_key = json.load(f)
            user_pub_key = [user_key["e"],user_key["d"]]
            serialized_result = json.dumps({"prediction": result}).encode("utf-8")
            
            encrypted_result_bytes = encrypt_payload(serialized_result, user_pub_key)
            encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode('utf-8')
            
            return_payload = {
                "status": "success",
                "detail": "Query executed cleanly",
                "encrypted_result": encrypted_result_base64, 
                "timestamp_processed": int(time.time())
            }
            
            del decrypted_query_bytes, plaintext_data
            del serialized_result, encrypted_result_bytes
            
            return return_payload

    except Exception as crypto_err:
            raise HTTPException(status_code=500, detail=f"Failed to secure query result tracking data: {crypto_err}")

    

@app.get("/user_data")
def userdata(request: Request):
    if not verify_owner(dict(request.headers)):
            raise HTTPException(status_code=401, detail="Unauthorized activity")
    cloud_user_data = get_current_user_data(CLOUD_DB_FILEPATH)
    return cloud_user_data

@app.get("/pending_user_requests")
def pending_requests(request: Request, mode="owner"):
    
    if not verify_owner(dict(request.headers)):
        raise HTTPException(status_code=401, detail="Unauthorized activity")
    return get_pending_user_requests(CLOUD_DB_FILEPATH, mode)

@app.post("/login")
def login(data: dict):
    if "payload_base64" not in data:
        raise HTTPException(status_code=400, detail="Malformed payload envelope: Missing encrypted data fields.")
        
    if data.get("version") != PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")

    try:
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")
    
    try:
        # Translate base64 text track characters back into true binary ciphertext bytes using 'data'
        raw_ciphertext_bytes = base64.b64decode(data["payload_base64"])
        
        # Pass binary packet to your secure verification/decryption engine
        decrypted_auth_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        auth_data = json.loads(decrypted_auth_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic authentication verification failed: {crypto_err}")

    try:
        UID = str(auth_data["UID"])
        password = auth_data["password"]
    except KeyError:
        raise HTTPException(status_code=400, detail="Missing required keys 'UID' or 'password' inside decrypted payload.")

    cloud_user_data = get_current_user_data(CLOUD_DB_FILEPATH)
    
    if UID not in cloud_user_data:
        raise HTTPException(status_code=404, detail="User Not Found. Register first!")
        
    stored_password = cloud_user_data[UID].get("password") if isinstance(cloud_user_data[UID], dict) else cloud_user_data[UID]
    if stored_password != password:
        raise HTTPException(status_code=401, detail="Incorrect Password")

    # Generate token
    payload = {
        "sub": UID,
        "exp": datetime.now(timezone.utc) +
               timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    }

    access_token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )



    try:
        # 1. Your original comprehensive token response payload dictionary structure
        plaintext_token_payload = {
            "detail": "Login successful",
            "access_token": access_token,
            "token_type": "bearer",
            "UID": UID
        }

        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
                user_key = json.load(f)
        user_pub_key = [user_key["e"],user_key["d"]]
        
        # 2. Serialize and cryptographically seal the sensitive token block via User's Public Key
        serialized_token = json.dumps(plaintext_token_payload).encode("utf-8")
        encrypted_token_bytes = encrypt_payload(serialized_token, user_pub_key)
        encrypted_token_base64 = base64.b64encode(encrypted_token_bytes).decode('utf-8')
        
        # 3. Construct the outer transport return wrapper envelope (leaves status visible for networking)
        return_payload = {
            "status": "success",
            "detail": "Authentication validation complete",
            "encrypted_result": encrypted_token_base64, # <--- Your sealed authorization credentials pack
            "timestamp_processed": int(time.time())
        }
        
        # Property 7: Explicit context variable memory sanitation before hitting exit paths
        del decrypted_auth_bytes, serialized_token, encrypted_token_bytes
        del auth_data, plaintext_token_payload
        
        return return_payload

    except Exception as response_crypto_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Failed to cryptographically secure outbound login session data: {response_crypto_err}"
        )


## TRY LATER: Create a unique string for each user by concatenating ph_no, name, mail_id and add it to user_data and user_requests, so that we can check multiple register attempt from a single person


@app.post("/register")
def RequestForUserRegistration(data: dict):
    
    if "payload_base64" not in data:
        raise HTTPException(status_code=400, detail="Malformed registration envelope: Missing encrypted data fields.")
        
    if data.get("version") != PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")

    with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
        user_key = json.load(f)
    user_pub_key = [user_key["e"],user_key["d"]]
    # 2. Ingest Local Cloud Secret Private Key Matrix dynamically from absolute structures
    try:
        
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")

    # =====================================================================
    # STEP 3: DECRYPT THE INCOMING USER REGISTRATION PROFILE
    # =====================================================================
    try:
        # Translate base64 text track characters back into true binary ciphertext bytes
        raw_ciphertext_bytes = base64.b64decode(data["payload_base64"])
        
        # Pass binary packet to your secure zero-third-party decryption engine
        decrypted_info_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        user_registration_profile = json.loads(decrypted_info_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic registration verification failed: {crypto_err}")

    try:
        cloud_user_data = get_current_user_data(CLOUD_DB_FILEPATH)
        print("accessed cloud user data")
        
        # Extract properties out of the decrypted dictionary layout mapping elements
        UID = str(user_registration_profile.get("UID", ""))
        if UID == "":
            UID = str(np.random.randint(10000, 100000))

        name = user_registration_profile["name"]
        ph_no = str(user_registration_profile["ph_no"])
        mail_id = user_registration_profile["mail_id"]

        current_user_requests = get_pending_user_requests(CLOUD_DB_FILEPATH)
        print("UID :", repr(UID))
        print("Existing UIDs:", list(current_user_requests.keys()))

        # Deduplication check loop across live records and pending database tables
        while UID in current_user_requests.keys() or UID in cloud_user_data.keys():
            UID = str(np.random.randint(10000, 100000))

        # Reconstruct the finalized tracking dictionary payload matching your system models
        user_registration_profile["UID"] = UID
        
        # Mirroring your data_dict setup logic natively
        data_dict = copy.deepcopy(user_registration_profile)
        data_dict["status"] = "Waiting for Owner's Approval"

        # Commit parameters cleanly to your database file destination
        save_user_requests(cloud_db=CLOUD_DB_FILEPATH, user_requests_data=data_dict)
        
    except KeyError as k_err:
        raise HTTPException(status_code=400, detail=f"Registration aborted: Missing required schema field {k_err}")
    except Exception as db_err:
        raise HTTPException(status_code=500, detail=f"Internal database registration engine failure: {db_err}")

    try:
        plaintext_registration_result = {
            "detail": f"Request Submitted, Save UID for later transactions. UID: {UID}",
            "UID": UID
        }
        
        serialized_result = json.dumps(plaintext_registration_result).encode("utf-8")
        encrypted_result_bytes = encrypt_payload(serialized_result, user_pub_key)
        encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode('utf-8')
        
        return_payload = {
            "status": "success",
            "detail": "User registration request logged successfully",
            "encrypted_result": encrypted_result_base64, # <--- Your sealed registration dictionary variables
            "timestamp_processed": int(time.time())
        }
        
        # Property 7: Explicit session working context memory sanitation ahead of exit paths
        del  user_pub_key, decrypted_info_bytes, serialized_result, encrypted_result_bytes
        del user_registration_profile, data_dict, plaintext_registration_result
        
        return return_payload

    except Exception as response_crypto_err:
        raise HTTPException(
            status_code=500, 
            detail=f"Failed to cryptographically secure return registration status response channel: {response_crypto_err}"
        )


@app.post("/registration_status") # This function needs a massive change in how status is stored, COOL STUFF though !
async def check_status(data: dict):
    """
    Ingests an encrypted status checking transit envelope, decrypts user queries,
    evaluates credentials, and returns an encrypted response payload back to the user.
    """
    # 1. Structural Validation Checklist checks
    if "payload_base64" not in data:
        raise HTTPException(status_code=400, detail="Malformed payload envelope: Missing encrypted data fields.")


    with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
                    user_key = json.load(f)
    user_pub_key = [user_key["e"],user_key["d"]]
    # 2. Ingest Local Cloud Secret Private Key Matrix dynamically from absolute structures
    try:
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")

    # =====================================================================
    # STEP 3: DECRYPT THE INCOMING QUERY PARAMETERS
    # =====================================================================
    try:
        raw_ciphertext_bytes = base64.b64decode(data["payload_base64"])
        decrypted_auth_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        query_payload = json.loads(decrypted_auth_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic verification failed: {crypto_err}")

    # =====================================================================
    # STEP 4: RUN DATABASE USER REQUEST STATUS EVALUATIONS
    # =====================================================================
    try:
        UID = str(query_payload["UID"])
        password = query_payload["password"]
    except KeyError:
        raise HTTPException(status_code=400, detail="Missing required fields 'UID' or 'password' inside decrypted packet.")


    cloud_user_data = get_current_user_data(CLOUD_DB_FILEPATH)
    current_user_requests = get_pending_user_requests(CLOUD_DB_FILEPATH)
    rejected_user_data = get_rejected_user_requests_data(CLOUD_DB_FILEPATH)


    
    
    if UID in current_user_requests.keys():
        if current_user_requests[UID]["password"] == password:
            # Dynamically reads whatever specific status string is currently recorded (e.g. "Waiting for Owner's Approval")
            plaintext_msg = {"detail": "Waiting for Approval"}
        else:
            plaintext_msg = {"detail": "Wrong Password !"}        

    elif UID in cloud_user_data.keys():   
        if cloud_user_data[UID]["password"] == password:
            plaintext_msg = {"detail": "Owner Approved. Login for more !"}
        else:
            plaintext_msg = {"detail": "Wrong Password !"}   

    elif UID in rejected_user_data.keys():   
        if rejected_user_data[UID]["password"] == password:
            plaintext_msg = {"detail": "Owner Rejected the request"}
        else:
            plaintext_msg = {"detail": "Wrong Password !"}    

    else:
        # Fallback dictionary mapping if the unique identifier does not exist in any file tree index
        plaintext_msg = {"detail": f"Could not find request with UID: {UID}"}


    try:
        # Serialize and encrypt ONLY the evaluated status message dictionary
        serialized_result = json.dumps(plaintext_msg).encode("utf-8")
        encrypted_result_bytes = encrypt_payload(serialized_result, user_pub_key)
        encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode('utf-8')
        
        # Package into standard outer envelope fields
        return_payload = {
            "status": "success",
            "detail": "Status lookup complete",
            "encrypted_result": encrypted_result_base64,
            "timestamp_processed": int(time.time())
        }
        
        # Property 7: Strict explicit working memory sanitation ahead of returns
        del cloud_private_key, user_pub_key, decrypted_auth_bytes, serialized_result, encrypted_result_bytes
        del query_payload, plaintext_msg
        
        return return_payload

    except Exception as response_crypto_err:
        raise HTTPException(status_code=500, detail=f"Failed to cryptographically secure return channel data: {response_crypto_err}")


@app.post("/owner_decision")
async def request_handling(data: dict, request: Request):

    if not verify_owner(dict(request.headers)):
                raise HTTPException(401, "Unauthorized activity")

    
    
    if "encrypted_result" not in data:
            raise HTTPException(status_code=400, detail="Malformed feedback envelope: Missing encrypted data fields.")
            
    if data.get("version") != PROTOCOL_VERSION:
            raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")
    
        # 2. Ingest Local Cloud Secret Private Key Matrix dynamically from absolute structures
    print("Verification done")
    try:
            
            with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
                key_data = json.load(f)
            cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
            raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")

    print("Cloud pri key access done")
    
    try:
            raw_ciphertext_bytes = base64.b64decode(data["encrypted_result"])
            
            decrypted_feedback_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
            handling_payload = json.loads(decrypted_feedback_bytes.decode("utf-8"))
    except Exception as crypto_err:
            raise HTTPException(status_code=400, detail=f"Cryptographic feedback verification failed: {crypto_err}")

    print("Decryption done")
        
    
    try:
        with open(OWNER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            OWNER_PUBLIC_KEY_STR = f.read().strip() # .strip() removes accidental spaces or line breaks
            
        if not OWNER_PUBLIC_KEY_STR:
            raise ValueError("The public key file is empty.")
    
    except Exception as read_err:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to read the public key configuration file: {read_err}"
        )
    try:
        parts = OWNER_PUBLIC_KEY_STR.strip().split(":")
        owner_pub_key = (int(parts[0]), int(parts[1]))
    except Exception:
        raise HTTPException(status_code=500,detail="Internal Error: Cloud Server public key configuration string format is invalid."
    )

    accepted_user_data = {}
    rejected_UIDs = []

    

    print("Recieved owner decision:",handling_payload)
    owner_decision = handling_payload

    request_data = get_pending_user_requests(CLOUD_DB_FILEPATH)
    print("Pending request data: ")
    print(request_data)

   


    validated_UIDs = [UID for UID in owner_decision.keys()]
    print("validated UIDs:")
    print(validated_UIDs)
    for UID in validated_UIDs:
        if UID not in request_data.keys():
            continue
        if owner_decision[UID] == "yes":
            accepted_user_data[UID] = copy.deepcopy(request_data[UID])
        else:
            rejected_UIDs.append(UID)

    print("Accepted User data: ")
    print(accepted_user_data)
    
        
    save_user_data(CLOUD_DB_FILEPATH, accepted_user_data)
    remove_from_pending_requests_data(CLOUD_DB_FILEPATH, owner_decision)

    plaintext_msg= {"detail":"All the pending request processed"}

    try:
            # Serialize and encrypt ONLY the evaluated status message dictionary
            serialized_result = json.dumps(plaintext_msg).encode("utf-8")
            encrypted_result_bytes = encrypt_payload(serialized_result, owner_pub_key)
            encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode('utf-8')
            
            # Package into standard outer envelope fields
            return_payload = {
                "status": "Removed",
                "detail": "Status lookup complete",
                "encrypted_result": encrypted_result_base64,
                "timestamp_processed": int(time.time())
            }
            
            # Property 7: Strict explicit working memory sanitation ahead of returns
            del  encrypted_result_bytes, serialized_result, encrypted_result_base64
            del remove_payload, plaintext_msg
            
            return return_payload
    
    except Exception as response_crypto_err:
            raise HTTPException(status_code=500, detail=f"Failed to cryptographically secure return channel data: {response_crypto_err}")
    
    
    

@app.post("/remove_user") 
async def RemoveUser(data: dict, request: Request):
    if not verify_owner(dict(request.headers)):
            raise HTTPException(401, "Unauthorized activity")

    if "encrypted_result" not in data:
        raise HTTPException(status_code=400, detail="Malformed feedback envelope: Missing encrypted data fields.")
        
    if data.get("version") != PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")

    # 2. Ingest Local Cloud Secret Private Key Matrix dynamically from absolute structures
    try:
        
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")

    try:
        raw_ciphertext_bytes = base64.b64decode(data["encrypted_result"])
        
        decrypted_feedback_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        remove_payload = json.loads(decrypted_feedback_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic feedback verification failed: {crypto_err}")
    cloud_user_data = get_current_user_data(CLOUD_DB_FILEPATH)

    try:
        with open(OWNER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            OWNER_PUBLIC_KEY_STR = f.read().strip() # .strip() removes accidental spaces or line breaks
            
        if not OWNER_PUBLIC_KEY_STR:
            raise ValueError("The public key file is empty.")
    
    except Exception as read_err:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to read the public key configuration file: {read_err}"
        )
    try:
        parts = OWNER_PUBLIC_KEY_STR.strip().split(":")
        owner_pub_key = (int(parts[0]), int(parts[1]))
    except Exception:
        raise HTTPException(status_code=500,detail="Internal Error: Cloud Server public key configuration string format is invalid."
    )

    UID = remove_payload["UID"]
    print("UID received:", repr(UID))
    print("Existing UIDs:", list(cloud_user_data.keys()))
    if UID not in cloud_user_data:
        print("UID not found")
        raise HTTPException(status_code=404, detail="UID not available") 
    else:
        print("UID found in user data\nRemoving...")
        remove_from_user_data(CLOUD_DB_FILEPATH, UID)

    plaintext_msg = {"message":f"User with User ID: {UID} removed"}


    try:
        # Serialize and encrypt ONLY the evaluated status message dictionary
        serialized_result = json.dumps(plaintext_msg).encode("utf-8")
        encrypted_result_bytes = encrypt_payload(serialized_result, owner_pub_key)
        encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode('utf-8')
        
        # Package into standard outer envelope fields
        return_payload = {
            "status": "Removed",
            "detail": "Status lookup complete",
            "encrypted_result": encrypted_result_base64,
            "timestamp_processed": int(time.time())
        }
        
        # Property 7: Strict explicit working memory sanitation ahead of returns
        del  encrypted_result_bytes, serialized_result, encrypted_result_base64
        del remove_payload, plaintext_msg
        
        return return_payload

    except Exception as response_crypto_err:
        raise HTTPException(status_code=500, detail=f"Failed to cryptographically secure return channel data: {response_crypto_err}")





'''
def StoreFeedback(data: dict, UID: str = Depends(get_current_user)):

    feedback = data["feedback"]
    X = data["X"]
    y = data["y"]

     # Convert X into a NumPy array
    X = np.asarray(X)

    # Convert y into a NumPy string array
    # Works with lists, arrays and tuples of strings
    y = np.asarray(y, dtype=str)

    # Serialize X
    X_buffer = io.BytesIO()
    np.save(X_buffer, X, allow_pickle=False)
    X_bytes = X_buffer.getvalue()

    # Serialize y
    y_buffer = io.BytesIO()
    np.save(y_buffer, y, allow_pickle=False)
    y_bytes = y_buffer.getvalue()

    feedback_tuple = (UID, feedback, X_bytes, y_bytes)

    save_feedback(CLOUD_DB_FILEPATH, feedback_tuple)
'''
@app.post("/submit_feedback")
def StoreFeedback(
     data: dict, 
     UID: str = Depends(get_current_user)
     ):
    # UID comes from the verified login token, never from the request body.

    print("Authenticated UID:", UID)

    if "payload_base64" not in data:
        raise HTTPException(status_code=400, detail="Malformed feedback envelope: Missing encrypted data fields.")

    if data.get("version") != PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Protocol Version mismatch. Operation rejected.")

    try:
        with open(CLOUD_PRIVATE_KEY_FILE, "r", encoding="utf-8") as f:
            key_data = json.load(f)
        cloud_private_key = (int(key_data["d"]), int(key_data["n"]))
    except Exception as key_err:
        raise HTTPException(status_code=500, detail=f"Cloud failing to load secret parameters: {key_err}")

    try:
        raw_ciphertext_bytes = base64.b64decode(data["payload_base64"])
        decrypted_bytes = decrypt_payload(raw_ciphertext_bytes, cloud_private_key)
        plaintext_data = json.loads(decrypted_bytes.decode("utf-8"))
    except Exception as crypto_err:
        raise HTTPException(status_code=400, detail=f"Cryptographic verification failed: {crypto_err}")

    try:
        feedback = plaintext_data["feedback"]
        X = plaintext_data["X"]
        y = plaintext_data["y"]
    except KeyError as k_err:
        raise HTTPException(status_code=400, detail=f"Missing required field {k_err} inside decrypted feedback.")

    if not isinstance(feedback, str) or not feedback.strip():
        raise HTTPException(status_code=400, detail="Feedback text is empty.")
    if len(feedback) > 2000:
        raise HTTPException(status_code=400, detail="Feedback is too long (2000 characters maximum).")

    try:
        # Convert X into a NumPy array and y into a NumPy string array
        X = np.asarray(X)
        if X.dtype.kind not in "fiu":
            raise ValueError("X must be numeric")
        y = np.asarray(y, dtype=str)

        # Serialize X
        X_buffer = io.BytesIO()
        np.save(X_buffer, X, allow_pickle=False)
        X_bytes = X_buffer.getvalue()

        # Serialize y
        y_buffer = io.BytesIO()
        np.save(y_buffer, y, allow_pickle=False)
        y_bytes = y_buffer.getvalue()
    except Exception as data_err:
        raise HTTPException(status_code=400, detail=f"Invalid feedback data: {data_err}")

    try:
        feedback_tuple = (UID, feedback, X_bytes, y_bytes)
        save_feedback(CLOUD_DB_FILEPATH, feedback_tuple)
    except Exception as db_err:
        raise HTTPException(status_code=500, detail=f"Could not store feedback: {db_err}")

    # Seal the confirmation with the user's public key, like the other responses.
    try:
        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            user_key = json.load(f)
        user_pub_key = [user_key["e"], user_key["d"]]

        serialized_result = json.dumps({"detail": "Feedback stored. Thank you!", "UID": UID}).encode("utf-8")
        encrypted_result_bytes = encrypt_payload(serialized_result, user_pub_key)
        encrypted_result_base64 = base64.b64encode(encrypted_result_bytes).decode("utf-8")

        return {
            "status": "success",
            "detail": "Feedback received",
            "encrypted_result": encrypted_result_base64,
            "timestamp_processed": int(time.time())
        }

    except Exception as response_crypto_err:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to secure the feedback confirmation: {response_crypto_err}"
        )
    
