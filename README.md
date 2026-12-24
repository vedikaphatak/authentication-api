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

# Library Management System

A Library Management System built using Python, FastAPI, SQLAlchemy, and SQLite.

## Project Overview

This project extends a user authentication API into a simple library management system. It allows users to view books, borrow available books, return borrowed books, and check their borrowing history.

## Technologies Used

- Python
- FastAPI
- SQLAlchemy
- SQLite
- Pydantic
- JWT Authentication
- Password Hashing
- Uvicorn

## Features

### User Authentication
- User registration
- User login
- JWT-based authentication
- User logout
- Forgot password
- Reset password

### Book Management
- Add new books
- View all books
- View available books
- Track total and available copies

### Book Issue and Return
- Issue a book
- Prevent issuing when no copies are available
- Set a 14-day due date
- Return an issued book
- Update available book copies

### User Library
- View currently borrowed books
- View personal borrowing history

## Project Structure

```text
authentication-api/
│
├── main.py
├── auth.py
├── database.py
├── models.py
├── schemas.py
├── library_schemas.py
├── seed_data.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/vedikaphatak/authentication-api.git
cd authentication-api
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure environment variables

Create a `.env` file and configure the required secret key according to the application's configuration.

Do not upload `.env` or secret keys to GitHub.

### 6. Initialize sample data

```bash
python seed_data.py
```

### 7. Run the application

```bash
uvicorn main:app --reload
```

## API Documentation

After starting the server, open:

http://127.0.0.1:8000/docs

FastAPI Swagger UI provides interactive API documentation and testing.

## Main API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/books` | View all books |
| GET | `/books/available` | View available books |
| POST | `/books` | Add a book |
| POST | `/books/issue/{book_id}` | Issue a book |
| POST | `/books/return/{book_id}` | Return a book |
| GET | `/my-books` | View currently borrowed books |
| GET | `/library/history` | View personal issue history |

Authentication endpoints from the original API are also retained.

## Database

The project uses SQLite with SQLAlchemy ORM.

Main database entities:

- User
- RevokedToken
- PasswordResetToken
- Book
- BookIssue

## Future Improvements

- Admin and librarian roles
- Fine calculation for overdue books
- Book search and filtering
- Book reservation system
- Automated testing
- Deployment

## Author

Vedika Phatak

GitHub: https://github.com/vedikaphatak