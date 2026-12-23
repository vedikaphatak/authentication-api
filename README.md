# Authentication API

A secure user authentication backend built using Python and FastAPI.

## Features

- User registration with first name and last name
- Email validation and duplicate account prevention
- Secure password hashing using Argon2
- JWT-based login authentication
- Protected user profile endpoint
- Logout with token revocation
- Forgot password functionality
- Password reset with expiring, single-use reset tokens

## Technologies

- Python
- FastAPI
- SQLite
- SQLAlchemy
- Argon2
- JWT
- Pydantic

## Installation

```bash
git clone https://github.com/vedikaphatak/authentication-api.git
cd authentication-api
python -m venv .venv
```

Activate the virtual environment and install dependencies:

```bash
pip install -r requirements.txt
```

## Run the application

```bash
uvicorn main:app --reload
```

## API Documentation

Open:

http://127.0.0.1:8000/docs

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /register | Register user |
| POST | /login | Login |
| GET | /me | Get current user |
| POST | /logout | Logout |
| POST | /forgot-password | Request reset |
| POST | /reset-password | Reset password |

## Security

Passwords are hashed using Argon2. JWT access tokens are used for authentication, and logout is implemented using token revocation.

Reset tokens are stored as hashes and expire after 15 minutes.

**Note:** The reset token is returned in the response only for local development. Production deployment requires verified email delivery and secure secret management.