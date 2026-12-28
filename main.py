
from datetime import datetime, timedelta, timezone
import time

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    status
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from sqlalchemy import update

import models
import schemas
import library_schemas

from database import engine, Base, get_db

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    generate_reset_token,
    hash_reset_token
)

from permissions import require_role


# =========================
# CREATE DATABASE TABLES
# =========================

Base.metadata.create_all(bind=engine)


# =========================
# FASTAPI APPLICATION
# =========================

app = FastAPI(
    title="Authentication and Library Management API",
    description="Authentication API with Role-Based Access Control and Library Management",
    version="2.0.0"
)

security = HTTPBearer()


# =========================
# GET CURRENT AUTHENTICATED USER
# =========================

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    token = credentials.credentials

    try:
        payload = decode_access_token(token)

        user_id = int(payload["sub"])
        jti = payload["jti"]
        token_version = payload.get("ver", 0)

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    revoked = db.query(models.RevokedToken).filter(
        models.RevokedToken.jti == jti
    ).first()

    if revoked:
        raise HTTPException(
            status_code=401,
            detail="Token has been revoked. Please login again."
        )

    user = db.query(models.User).filter(
        models.User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="User not found"
        )

    if token_version != user.token_version:
        raise HTTPException(
            status_code=401,
            detail="Session expired. Please login again."
        )

    return user


# =========================
# HOME
# =========================

@app.get("/")
def home():
    return {
        "message": "Welcome to Authentication and Library Management API",
        "status": "Running successfully"
    }


# =========================
# REGISTER
# =========================

@app.post(
    "/register",
    response_model=schemas.UserResponse,
    status_code=status.HTTP_201_CREATED
)
def register(
    user_data: schemas.RegisterRequest,
    db: Session = Depends(get_db)
):

    existing_user = db.query(models.User).filter(
        models.User.email == user_data.email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    new_user = models.User(
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        email=user_data.email,
        password_hash=hash_password(user_data.password),
        role="member"
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


# =========================
# LOGIN
# =========================

@app.post("/login")
def login(
    login_data: schemas.LoginRequest,
    db: Session = Depends(get_db)
):

    user = db.query(models.User).filter(
        models.User.email == login_data.email
    ).first()

    if not user or not verify_password(
        login_data.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    access_token = create_access_token({
        "sub": str(user.id),
        "ver": user.token_version
    })

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer"
    }


# =========================
# CURRENT USER PROFILE
# =========================

@app.get(
    "/me",
    response_model=schemas.UserResponse
)
def get_my_profile(
    current_user: models.User = Depends(get_current_user)
):
    return current_user


# =========================
# LOGOUT
# =========================

@app.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    payload = decode_access_token(credentials.credentials)

    revoked_token = models.RevokedToken(
        jti=payload["jti"]
    )

    db.add(revoked_token)
    db.commit()

    return {
        "message": "Logout successful"
    }


# =========================
# FORGOT PASSWORD
# =========================

@app.post("/forgot-password")
def forgot_password(
    request: schemas.ForgotPasswordRequest,
    db: Session = Depends(get_db)
):

    user = db.query(models.User).filter(
        models.User.email == request.email
    ).first()

    if user:
        reset_token = generate_reset_token()
        token_hash = hash_reset_token(reset_token)

        reset_record = models.PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=int(time.time()) + 900,
            used=False
        )

        db.add(reset_record)
        db.commit()

        # Local development demo only.
        # In production, send this token through verified email.
        print(f"Development password reset token: {reset_token}")

    return {
        "message": "If the account exists, a password reset request has been created."
    }


# =========================
# RESET PASSWORD
# =========================

@app.post("/reset-password")
def reset_password(
    request: schemas.ResetPasswordRequest,
    db: Session = Depends(get_db)
):

    token_hash = hash_reset_token(request.token)

    reset_record = db.query(
        models.PasswordResetToken
    ).filter(
        models.PasswordResetToken.token_hash == token_hash,
        models.PasswordResetToken.used == False
    ).first()

    if not reset_record:
        raise HTTPException(
            status_code=400,
            detail="Invalid or already used reset token"
        )

    if reset_record.expires_at < int(time.time()):
        raise HTTPException(
            status_code=400,
            detail="Reset token has expired"
        )

    user = db.query(models.User).filter(
        models.User.id == reset_record.user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    user.password_hash = hash_password(request.new_password)

    # Invalidate previously issued JWT tokens
    user.token_version += 1

    reset_record.used = True

    db.commit()

    return {
        "message": "Password reset successfully. Please login with your new password."
    }


# =========================
# GET ALL REGISTERED USERS
# ADMIN ONLY
# =========================

@app.get("/users", tags=["Users"])
def get_all_users(
    current_user: models.User = Depends(
        require_role(
            "admin",
            current_user_dependency=get_current_user
        )
    ),
    db: Session = Depends(get_db)
):

    users = db.query(models.User).all()

    return [
        {
            "id": user.id,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "email": user.email,
            "role": user.role,
            "created_at": user.created_at
        }
        for user in users
    ]


# =========================
# UPDATE USER ROLE
# ADMIN ONLY
# =========================

@app.patch("/users/{user_id}/role", tags=["Users"])
def update_user_role(
    user_id: int,
    role_data: schemas.RoleUpdateRequest,
    current_user: models.User = Depends(
        require_role(
            "admin",
            current_user_dependency=get_current_user
        )
    ),
    db: Session = Depends(get_db)
):

    user = db.query(models.User).filter(
        models.User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    user.role = role_data.role

    db.commit()
    db.refresh(user)

    return {
        "message": "User role updated successfully",
        "user_id": user.id,
        "role": user.role
    }


# =========================
# LIBRARY MANAGEMENT APIs
# =========================


# VIEW ALL BOOKS
@app.get(
    "/books",
    response_model=list[library_schemas.BookResponse],
    tags=["Library"]
)
def get_books(
    db: Session = Depends(get_db)
):
    return db.query(models.Book).order_by(
        models.Book.id
    ).all()


# VIEW AVAILABLE BOOKS
@app.get(
    "/books/available",
    response_model=list[library_schemas.BookResponse],
    tags=["Library"]
)
def get_available_books(
    db: Session = Depends(get_db)
):
    return db.query(models.Book).filter(
        models.Book.available_copies > 0
    ).all()


# =========================
# ADD A BOOK
# ADMIN AND LIBRARIAN ONLY
# =========================

@app.post(
    "/books",
    response_model=library_schemas.BookResponse,
    status_code=201,
    tags=["Library"]
)
def add_book(
    book_data: library_schemas.BookCreate,
    current_user: models.User = Depends(
        require_role(
            "admin",
            "librarian",
            current_user_dependency=get_current_user
        )
    ),
    db: Session = Depends(get_db)
):

    existing = db.query(models.Book).filter(
        models.Book.isbn == book_data.isbn
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="ISBN already exists"
        )

    book = models.Book(
        title=book_data.title,
        author=book_data.author,
        isbn=book_data.isbn,
        total_copies=book_data.total_copies,
        available_copies=book_data.total_copies
    )

    db.add(book)
    db.commit()
    db.refresh(book)

    return book


# =========================
# DELETE A BOOK
# ADMIN ONLY
# =========================

@app.delete(
    "/books/{book_id}",
    tags=["Library"]
)
def delete_book(
    book_id: int,
    current_user: models.User = Depends(
        require_role(
            "admin",
            current_user_dependency=get_current_user
        )
    ),
    db: Session = Depends(get_db)
):

    book = db.query(models.Book).filter(
        models.Book.id == book_id
    ).first()

    if not book:
        raise HTTPException(
            status_code=404,
            detail="Book not found"
        )

    # Preserve old issue history.
    any_issue = db.query(models.BookIssue).filter(
        models.BookIssue.book_id == book_id
    ).first()

    if any_issue:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete a book with existing issue history"
        )

    db.delete(book)
    db.commit()

    return {
        "message": "Book deleted successfully"
    }


# =========================
# ISSUE A BOOK
# ALL AUTHENTICATED ROLES
# =========================

@app.post(
    "/books/issue/{book_id}",
    tags=["Library"]
)
def issue_book(
    book_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    book = db.query(models.Book).filter(
        models.Book.id == book_id
    ).first()

    if not book:
        raise HTTPException(
            status_code=404,
            detail="Book not found"
        )

    existing_issue = db.query(models.BookIssue).filter(
        models.BookIssue.book_id == book_id,
        models.BookIssue.user_id == current_user.id,
        models.BookIssue.status == "issued"
    ).first()

    if existing_issue:
        raise HTTPException(
            status_code=409,
            detail="You have already issued this book"
        )

    try:
        result = db.execute(
            update(models.Book)
            .where(
                models.Book.id == book_id,
                models.Book.available_copies > 0
            )
            .values(
                available_copies=models.Book.available_copies - 1
            )
        )

        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Book is currently unavailable"
            )

        issue = models.BookIssue(
            user_id=current_user.id,
            book_id=book_id,
            due_date=datetime.now(timezone.utc) + timedelta(days=14),
            status="issued"
        )

        db.add(issue)
        db.commit()
        db.refresh(issue)

        return {
            "message": "Book issued successfully",
            "issue_id": issue.id,
            "book": book.title,
            "due_date": issue.due_date
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Book issue failed"
        )


# =========================
# RETURN OWN BOOK
# ALL AUTHENTICATED ROLES
# =========================

@app.post(
    "/books/return/{book_id}",
    tags=["Library"]
)
def return_book(
    book_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    issue = db.query(models.BookIssue).filter(
        models.BookIssue.book_id == book_id,
        models.BookIssue.user_id == current_user.id,
        models.BookIssue.status == "issued"
    ).first()

    if not issue:
        raise HTTPException(
            status_code=404,
            detail="No active issue found for this book"
        )

    try:
        issue.status = "returned"
        issue.returned_at = datetime.now(timezone.utc)

        result = db.execute(
            update(models.Book)
            .where(models.Book.id == book_id)
            .values(
                available_copies=models.Book.available_copies + 1
            )
        )

        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(
                status_code=404,
                detail="Book not found"
            )

        db.commit()

        return {
            "message": "Book returned successfully"
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Book return failed"
        )


# =========================
# LIBRARIAN / ADMIN RETURN
# ANY USER'S ACTIVE ISSUE
# =========================

@app.post(
    "/library/issues/{issue_id}/return",
    tags=["Library"]
)
def librarian_return_book(
    issue_id: int,
    current_user: models.User = Depends(
        require_role(
            "admin",
            "librarian",
            current_user_dependency=get_current_user
        )
    ),
    db: Session = Depends(get_db)
):

    issue = db.query(models.BookIssue).filter(
        models.BookIssue.id == issue_id,
        models.BookIssue.status == "issued"
    ).first()

    if not issue:
        raise HTTPException(
            status_code=404,
            detail="Active issue not found"
        )

    try:
        issue.status = "returned"
        issue.returned_at = datetime.now(timezone.utc)

        result = db.execute(
            update(models.Book)
            .where(models.Book.id == issue.book_id)
            .values(
                available_copies=models.Book.available_copies + 1
            )
        )

        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(
                status_code=404,
                detail="Book not found"
            )

        db.commit()

        return {
            "message": "Book returned successfully",
            "issue_id": issue.id
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Book return failed"
        )


# =========================
# VIEW MY BORROWED BOOKS
# =========================

@app.get(
    "/my-books",
    tags=["Library"]
)
def my_books(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    return db.query(models.BookIssue).filter(
        models.BookIssue.user_id == current_user.id,
        models.BookIssue.status == "issued"
    ).all()


# =========================
# VIEW MY ISSUE HISTORY
# =========================

@app.get(
    "/library/history",
    tags=["Library"]
)
def library_history(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    return db.query(models.BookIssue).filter(
        models.BookIssue.user_id == current_user.id
    ).order_by(
        models.BookIssue.id.desc()
    ).all()
