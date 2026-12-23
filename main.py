
import time

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    status
)

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from sqlalchemy.orm import Session

from database import engine, Base, get_db
import models
import schemas

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    generate_reset_token,
    hash_reset_token
)


# Create database tables
Base.metadata.create_all(bind=engine)


# FastAPI application
app = FastAPI(
    title="Authentication API",
    description="Secure User Authentication System",
    version="1.0.0"
)


security = HTTPBearer()


# ---------------------------------
# GET CURRENT AUTHENTICATED USER
# ---------------------------------

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    token = credentials.credentials

    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
        jti = payload["jti"]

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

    return user


# ---------------------------------
# HOME
# ---------------------------------

@app.get("/")
def home():
    return {
        "message": "Welcome to Authentication API",
        "status": "Running successfully"
    }


# ---------------------------------
# REGISTER
# ---------------------------------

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
        password_hash=hash_password(user_data.password)
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


# ---------------------------------
# LOGIN
# ---------------------------------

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
        "sub": str(user.id)
    })

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer"
    }


# ---------------------------------
# CURRENT USER PROFILE
# ---------------------------------

@app.get("/me", response_model=schemas.UserResponse)
def get_my_profile(
    current_user: models.User = Depends(get_current_user)
):
    return current_user


# ---------------------------------
# LOGOUT
# ---------------------------------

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


# ---------------------------------
# FORGOT PASSWORD
# ---------------------------------

@app.post("/forgot-password")
def forgot_password(
    request: schemas.ForgotPasswordRequest,
    db: Session = Depends(get_db)
):

    user = db.query(models.User).filter(
        models.User.email == request.email
    ).first()

    if not user:
        return {
            "message": "If the account exists, a reset request has been created."
        }

    # Generate secure random token
    reset_token = generate_reset_token()

    # Store only token hash
    token_hash = hash_reset_token(reset_token)

    reset_record = models.PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=int(time.time()) + 900,
        used=False
    )

    db.add(reset_record)
    db.commit()

    # Development demo only
    return {
        "message": "Password reset request created",
        "reset_token": reset_token,
        "note": "Development only. In production, send this token through verified email."
    }


# ---------------------------------
# RESET PASSWORD
# ---------------------------------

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

    reset_record.used = True

    db.commit()

    return {
        "message": "Password reset successfully. Please login with your new password."
    }
