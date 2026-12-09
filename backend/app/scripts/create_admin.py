import argparse, getpass
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from app.core.config import settings
from app.security.passwords import hash_password

def main():
    parser = argparse.ArgumentParser(description="Create the initial SecureAccess administrator")
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()
    password = getpass.getpass("Administrator password (6+ characters): ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match")
    password_hash = hash_password(password)
    client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=3000)
    try:
        db = client[settings.mongodb_database]
        db.command("ping")
        if db.users.find_one({"$or": [{"username": args.username}, {"email": args.email}]}):
            raise SystemExit("A user with that username or email already exists")
        db.users.insert_one({"username": args.username, "email": args.email, "password_hash": password_hash, "role": "Administrator", "status": "Active", "mfa_enabled": False})
        db.users.create_index("username", unique=True)
        db.users.create_index("email", unique=True)
        print("Administrator created. Sign in and enroll MFA.")
    finally:
        client.close()

if __name__ == "__main__":
    main()
