import numpy as np
import json
import os
from pathlib import Path
# Creating fake users

## NOTE: user_id here has nothing to do with cloud_user_id... This is just user_id
def create_fake_users():
    np.random.seed(42)
    user_names = ["Nishanth","Tharshana","Rohit","John","Alice","Bob","Eve","Nisha","Rohin","Tharuni"]
    user_ids = []
    user_ph_nos = []
    user_mail_ids = []
    user_passwords = []
    user_data = {}

    for i,name in enumerate(user_names):

        # user_end_user_id (ID to manage fake users for debugging purposes)
        user_id = name[:4].lower().strip()
        while user_id in user_ids:
            user_id = user_id + str(np.random.randint(100, 1000))
        

        # Phone number
        ph_no = str(np.random.randint(1000, 10000))
        while ph_no in user_ph_nos:
                ph_no = str(np.random.randint(1000, 10000))
        


        # Mail ID and Password
        mail_id = user_id + "@cloud.ac.in"
        password = user_id + "@" + str(np.random.randint(10,100)) + "#*"

        # Updating the lists
        user_ids.append(user_id)
        user_ph_nos.append(ph_no)
        user_mail_ids.append(mail_id)
        user_passwords.append(password)

        # Dictionary updation
        user_data[i] = {
                        "user_end_user_id":user_id,
                        "name":name,
                        "ph_no":ph_no,
                        "mail_id":mail_id,
                        "password":password,
                        "UID":"",
                        
                        }
    DIR = Path("Project/User")
    filename = "fake_user_data.json"
    fake_user_data_file = os.path.join(DIR, filename)


    with open(fake_user_data_file, "w", encoding="utf-8" ) as file:
        json.dump(user_data, file, indent = 4)

    return "fake_users_created"

def update_fake_users(key: int, data: dict):

    DIR = Path("Project/User")
    filename = "fake_user_data.json"
    fake_user_data_file = os.path.join(DIR, filename)
    with open(fake_user_data_file, "r", encoding="utf-8" ) as file:
        fake_user_data = json.load(file)
    """for key, value in data:
        fake_user_data[UID][key] = value"""
    fake_user_data[str(key)].update(data)
    with open(fake_user_data_file, "w", encoding="utf-8" ) as file:
            json.dump(fake_user_data, file, indent = 4)
     
         


