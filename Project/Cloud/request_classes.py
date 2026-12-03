from pydantic import BaseModel

class UserRegistrationRequest(BaseModel):
    user_end_user_id: str
    name: str 
    ph_no: str # change int as needed
    mail_id: str
    password: str
    UID: str

class UserLoginRequest(BaseModel):
    UID: str
    password: str

class OwnerRequest(BaseModel):
    owner: str
    API_key: str
