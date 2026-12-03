import torch
import numpy as np
import json
import os
from fastapi import HTTPException, Depends
import sqlite3
from request_classes import UserRegistrationRequest
import jwt

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import requests


#SECRET_KEY_ = os.environ["JWT_SECRET_KEY"] # We should use this once we enable our env
SECRET_KEY = "4ad19ce7161db81e249e57d148c2eef0679b7d9c1383951c17713c855c1a5719"

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

# NEW CHANGES:

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):

    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        UID = payload.get("sub")

        if UID is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        return UID
    except jwt.ExpiredSignatureError:
        print("")

    except jwt.InvalidSignatureError:
        print("")

    except jwt.InvalidTokenError as e:
        print('')

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

def save_feedback(cloud_db: str, feedback_tuple):
    
    if not os.path.exists(cloud_db):
        print(f"No Database named {cloud_db} exist. Creating a database with the same name !!") # Debugging Line

    with sqlite3.connect(cloud_db) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        cursor = connection.cursor()
        # LATER:  Think of changing password column to password hash
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS feedback_data (
                QUID INTEGER PRIMARY KEY AUTOINCREMENT,
                UID TEXT,
                feedback TEXT,
                X BLOB NOT NULL,
                y BLOB NOT NULL,

                FOREIGN KEY (UID) REFERENCES user_data(UID)
            )
        """)

        cursor.execute(
            "INSERT INTO feedback_data (UID,feedback,X,y) VALUES (?, ?, ?, ?)", 
            feedback_tuple
        )

        connection.commit()
            



# NO CHANGE NEEDED : ###########################################################################################################

def preprocess(X, config):
    X = np.asarray(X, dtype=np.float32)
    X = X.reshape(-1, config["d_in"])
    mean = config["mean"]
    std = config["std"]
    X = (X - mean)/(std + 1e-8)
    X = torch.tensor(X, dtype=torch.float32)
    return X

def inv_dict(label_map: dict):
    return {value:key for key,value in label_map.items()}

def owner_specififc_format_json(data_table: list):
    user_requests_data = {}
    column_names = ["UID", "user_end_user_id", "name", "ph_no", "mail_id", "password"]
    for row in data_table:
        user_wise_info = {}
        for i in range(len(column_names)):
             user_wise_info[column_names[i]] = row[i]

        user_requests_data[row[0]] = user_wise_info
    return user_requests_data


# CHANGE NEEEDED ###########################################################################
     


def get_current_user_data(cloud_db: str):

    if not os.path.exists(cloud_db):
        print(f"No Database named {cloud_db} exist !!") # Debugging Line
        return {}

    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        cursor.execute("""
                    CREATE TABLE IF NOT EXISTS user_data (
                        UID TEXT PRIMARY KEY,
                        user_end_user_id TEXT,
                        name TEXT NOT NULL,
                        ph_no TEXT,
                        mail_id TEXT UNIQUE,
                        password TEXT 
                    )
                """)

        cursor.execute("SELECT UID, user_end_user_id, name, ph_no, mail_id, password FROM user_data")
        results = cursor.fetchall()
        cloud_user_data = owner_specififc_format_json(results)
    
    return cloud_user_data


def save_user_data(cloud_db: str, users_data: dict):

    if not os.path.exists(cloud_db):
        print(f"No Database named {cloud_db} exist. Creating a database with the same name !!") # Debugging Line

    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        # LATER:  Think of changing password column to password hash
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_data (
                UID TEXT PRIMARY KEY,
                user_end_user_id TEXT,
                name TEXT NOT NULL,
                ph_no TEXT,
                mail_id TEXT UNIQUE,
                password TEXT 
            )
        """)
        user_tuples = [
            (
                user["UID"],
                user["user_end_user_id"],
                user["name"],
                user["ph_no"],
                user["mail_id"],
                user["password"]
            )
            for user in users_data.values() 
        ]

        cursor.executemany(
            "INSERT INTO user_data (UID, user_end_user_id, name, ph_no, mail_id, password) VALUES (?, ?, ?, ?, ?, ?)", 
            user_tuples
        )

        connection.commit()
            
def remove_from_user_data(cloud_db: str, UID):

    if not os.path.exists(cloud_db):
            print(f"No Database named {cloud_db} exist !!") # Debugging Line
            return 
    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        cursor.execute("DELETE FROM user_data WHERE UID = ?", (UID,))
        connection.commit()



def get_pending_user_requests(cloud_db: str, mode: str = "cloud"): # Function name is kind of confusing might change later

    """
    filepath: filepath where the user_requests.json file is stored
    mode: takes values "cloud" or "owner"
    mode = cloud -> returns the entire requests data, including data with status : "Waiting for Owner's Approval", "Approved by Owner", "Rejected by owner"
    mode = owner -> returns data with status = "Waiting for Owner's Approval"
    
    """
    if mode not in ["cloud","owner"]:
            raise HTTPException(status_code=404, detail="Unknown mode")
    if not os.path.exists(cloud_db):
            print(f"No database found in the given filepath !!")
            return {}
    

    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        cursor.execute("""
                    CREATE TABLE IF NOT EXISTS user_requests_data (
                        UID TEXT PRIMARY KEY,
                        user_end_user_id TEXT,
                        name TEXT NOT NULL,
                        ph_no TEXT,
                        mail_id TEXT UNIQUE,
                        password TEXT 
                    )
                """)
        cursor.execute("SELECT UID, user_end_user_id, name, ph_no, mail_id, password FROM user_requests_data")

        results = cursor.fetchall()

        user_requests_data = owner_specififc_format_json(results)

    return user_requests_data

def save_user_requests(cloud_db: str, user_requests_data: dict):

    connection = sqlite3.connect(cloud_db)
    cursor = connection.cursor()

    if not os.path.exists(cloud_db):
        print(f"No Database named {cloud_db} exist. Creating a database with the same name !!") # Debugging Line
        
    
    # LATER:  Think of changing password column to password hash
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_requests_data (
            UID TEXT PRIMARY KEY,
            user_end_user_id TEXT,
            name TEXT NOT NULL,
            ph_no TEXT,
            mail_id TEXT UNIQUE,
            password TEXT 
        )
    """)

    user_requests_data_ = (
                    user_requests_data["UID"],
                    user_requests_data["user_end_user_id"],
                    user_requests_data["name"],
                    user_requests_data["ph_no"],
                    user_requests_data["mail_id"],
                    user_requests_data["password"],
                )

    
    cursor.execute("INSERT INTO user_requests_data (UID, user_end_user_id, name, ph_no, mail_id, password) VALUES (?, ?, ?, ?, ?, ?)", user_requests_data_)
    connection.commit()

    connection.close() 



def remove_from_pending_requests_data(cloud_db: str, owner_decision: dict):
  

    if not os.path.exists(cloud_db):
        print(f"No database found in the given filepath !!")
        return {}

    validated_UIDs_tuples = [(str(UID),) for UID in owner_decision.keys()]

    pending_requests_data = get_pending_user_requests(cloud_db)
    rejected_UIDs = [UID for UID in owner_decision.keys() if owner_decision[UID] != "yes"]
    rejected_request_tuples = [
        (UID, pending_requests_data[UID]["password"]) 
        for UID in rejected_UIDs 
        if UID in pending_requests_data
        ]
    
    
    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        cursor.execute("""
                CREATE TABLE IF NOT EXISTS rejected_requests_data (
                    UID TEXT PRIMARY KEY,
                    password TEXT 
                )
            """)

        # Adding rejected data to rejected_requests_data before removing from user_request_data
        cursor.executemany(
                            "INSERT INTO rejected_requests_data (UID, password) VALUES (?, ?)", rejected_request_tuples
                        )
        connection.commit()

        # Delete all the validated from user_requests_data for all the validated UIDs
        cursor.executemany("DELETE FROM user_requests_data WHERE UID = ?", validated_UIDs_tuples)
        connection.commit()




def get_rejected_user_requests_data(cloud_db: str):
    if not os.path.exists(cloud_db):
        print(f"No database found in the given filepath !!")
        return {}
    with sqlite3.connect(cloud_db) as connection:
        cursor = connection.cursor()
        cursor.execute("""
                        CREATE TABLE IF NOT EXISTS rejected_requests_data (
                            UID TEXT PRIMARY KEY,
                            password TEXT 
                        )
                    """)
        cursor.execute("SELECT UID, password FROM rejected_requests_data")
        results = cursor.fetchall()
        column_names = ["UID","password"]
        rejected_data = {}
        for row in results:
            rejected_data[row[0]] = row[1]

        return rejected_data
        


     
        
        
    

     
    
"""
# JSON (OLD FUNCTIONS) 

def save_user_requests_json(filepath, user_requests):

    with open(filepath, "w", encoding = "utf-8") as file:
        json.dump(user_requests, file, indent=4)


def get_pending_user_requests_json(filepath, mode = "cloud"): # Function name is kind of confusing might change later

   
    #filepath: filepath where the user_requests.json file is stored
    #mode: takes values "cloud" or "owner"
    #mode = cloud -> returns the entire requests data, including data with status : "Waiting for Owner's Approval", "Approved by Owner", "Rejected by owner"
    #mode = owner -> returns data with status = "Waiting for Owner's Approval"
    
  
    if mode not in ["cloud","owner"]:
            raise HTTPException(status_code=404, detail="Unknown mode")
    if not os.path.exists(filepath):
            print(f"No userdata file found in the given filepath, Creating the file..")
            return {}
    
    
    with open(filepath, "r", encoding = "utf-8") as file:
        user_requests = json.load(file)

    if mode == "owner":
        UIDs_not_waiting = []
        for UID in user_requests.keys():
            if user_requests[UID]["status"] != "Waiting for Owner's Approval":
                UIDs_not_waiting.append(UID)
        
        for UID in UIDs_not_waiting:
            user_requests.pop(UID)
    return user_requests

def update_user_data_json(filepath, new_user_data):

    if not os.path.exists(filepath):
        print(f"No userdata file found in the given filepath, Creating the file..")

    with open(filepath, "w", encoding = "utf-8") as file:
        json.dump(new_user_data, file, indent=4)


def get_current_user_data_json(filepath):
    if not os.path.exists(filepath):
        print(f"No userdata file found in the given filepath, Creating a new empty file {filepath}.json")
        return {}
    with open(filepath, "r", encoding = "utf-8") as file:
        cloud_user_data = json.load(file)
    return cloud_user_data
"""