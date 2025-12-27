import json
import os
import re

USER_FILE = 'users.json'

def load_users():
    if not os.path.exists(USER_FILE):
        with open(USER_FILE, 'w') as f:
            json.dump({}, f)
    with open(USER_FILE, 'r') as f:
        return json.load(f)

def save_users(users):
    with open(USER_FILE, 'w') as f:
        json.dump(users, f, indent=4)

def is_valid_email(email):
    return re.match(r"^[\w\.-]+@gmail\.com$", email) is not None

def authenticate_user(email, password):
    users = load_users()
    return email in users and users[email] == password

def register_user(email, password):
    users = load_users()
    if email in users:
        return False
    users[email] = password
    save_users(users)
    return True
