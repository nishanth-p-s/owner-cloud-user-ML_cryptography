
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
import json
from user_requests import RequestForQuery, RequestForLogin, RequestForRegistration, RequestForRegistrationStatus, SubmitFeedback
import sys
import os
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
from Encryption.encryption_functions import encrypt_payload, decrypt_payload
from Communication.URLS import CLOUD_URL, OWNER_URL, USER_URL

CLOUD_PUBLIC_KEY_FILE = "All_Keys/Cloud/cloud_public.txt"
OWNER_PUBLIC_KEY_FILE = "All_Keys/Owner/owner_public.txt"

USER_PUBLIC_KEY_FILE = "All_Keys/User/public.json"
USER_PRIVATE_KEY_FILE = "All_Keys/User/private.json"



app = FastAPI(title="Local User API")

# Allow your frontend to communicate with this local API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5500",
        "http://127.0.0.1:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class QueryRequest(BaseModel):
    X: list

class RegistraionRequest(BaseModel):
    user_end_user_id: str
    name: str 
    ph_no: str # change int as needed
    mail_id: str
    password: str
    UID: str

class UserLoginRequest(BaseModel):
    UID: str
    password: str


class FeedbackRequest(BaseModel):
    feedback: str
    X: list
    y: list[str]


# Create a session for this request.
cloud_session = requests.Session()

@app.post("/login")
def login(
    data: UserLoginRequest,
):
    try:

        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key = json.load(f)

        # This calls your existing encrypted Python function.
        response = RequestForLogin(
            data.model_dump()
        )

        return response

    except Exception as e:

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )

    finally:
        cloud_session.close()
    
    
    
@app.post("/query")
def query(
    data: QueryRequest,
    authorization: str = Header(None)
):

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing authentication token"
        )


    cloud_session.headers.update({
        "Authorization": authorization
    })

    try:


        with open(USER_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
            public_key = json.load(f)

        # This calls your existing encrypted Python function.
        prediction = RequestForQuery(
            data.X,
            cloud_session
        )

        return {
            "prediction": prediction,
            "pk": public_key
        }

    except Exception as e:

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )

    finally:
        cloud_session.close()

    
@app.post("/register")
def register(
    data: RegistraionRequest
):


    try:

        # This calls your existing encrypted Python function.
        result = RequestForRegistration(
            data.model_dump()
        )

        return result

    except Exception as e:

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )

    finally:
        cloud_session.close()

@app.post("/registration_status")
def registration_status(
    data: UserLoginRequest
):

    try:

        print("sending it to cloud")
    
        # This calls your existing encrypted Python function.
        result = RequestForRegistrationStatus(
            data.model_dump()
        )
        print("result")
        print(result)

        return result
    
    except Exception as e:

        print("here is the problem")

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )
    

    finally:
        cloud_session.close()

@app.post("/submit_feedback")
def submit_feedback(
    data: FeedbackRequest,
    authorization: str = Header(None)
):

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing authentication token"
        )
    print("Authorization received:", authorization)
    cloud_session.headers.update({
            "Authorization": authorization
        })

    

    try:
        # Encrypts for the cloud, sends it, and decrypts the cloud's reply.
        #with requests.Session() as session:
                   # session.headers.update({"Authorization": authorization})

        return SubmitFeedback(
            data.feedback,
            data.X,
            data.y,
            cloud_session
        )
    

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )
    finally:
            cloud_session.close()


    
