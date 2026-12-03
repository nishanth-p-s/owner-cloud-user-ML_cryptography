from fastapi import Depends
from request_classes import OwnerRequest
import secrets


# Add this in some environment later
cloud_side_owner_data = {
    "owner_id":"alice",
    "api_key": "owner_API_K_12_@" # keeping "api_key" instead of "API_KEY" as the key, because the key for headers will be converted to small letters
    }

def verify_owner(owner_data: OwnerRequest):
    correct_id = secrets.compare_digest(owner_data.get("owner_id",0),cloud_side_owner_data["owner_id"])
    correct_api = secrets.compare_digest(owner_data.get("api_key",0),cloud_side_owner_data["api_key"])
    if correct_api and correct_id:
        return True
    return False
