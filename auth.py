from dotenv import load_dotenv
load_dotenv()
import os
import secrets
import hashlib

import jwt

from datetime import datetime, timedelta, timezone
from pwdlib import PasswordHash


# Password hashing
password_hasher = PasswordHash.recommended()


def hash_password(password: str):
    return password_hasher.hash(password)


def verify_password(password: str, hashed_password: str):
    return password_hasher.verify(password, hashed_password)



# JWT configuration
SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is missing. Please configure your .env file."
    )

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30



def create_access_token(data: dict):
    payload = data.copy()

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload.update({
        "exp": expire,
        "jti": secrets.token_urlsafe(16)
    })

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def decode_access_token(token: str):
    return jwt.decode(
        token,
        SECRET_KEY,
        algorithms=[ALGORITHM]
    )


# Password reset token generation
def generate_reset_token():
    return secrets.token_urlsafe(32)


def hash_reset_token(token: str):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()
