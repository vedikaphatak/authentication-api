
from sqlalchemy import (
    Column, Integer, String, DateTime,
    ForeignKey, Boolean, CheckConstraint
)
from sqlalchemy.sql import func

from database import Base


# =========================
# EXISTING AUTHENTICATION
# =========================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    first_name = Column(String(50), nullable=False)

    last_name = Column(String(50), nullable=False)

    email = Column(
        String(255),
        unique=True,
        index=True,
        nullable=False
    )

    password_hash = Column(String(255), nullable=False)

    # Role-Based Access Control
    role = Column(
        String(20),
        nullable=False,
        default="member",
        server_default="member"
    )
    
    token_version = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0"
    )

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti = Column(String(100), primary_key=True)

    revoked_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    token_hash = Column(String(64), unique=True, nullable=False)

    expires_at = Column(Integer, nullable=False)

    used = Column(Boolean, default=False, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


# =========================
# NEW LIBRARY MANAGEMENT
# =========================

class Book(Base):
    __tablename__ = "books"

    id = Column(Integer, primary_key=True, index=True)

    title = Column(String(200), nullable=False)

    author = Column(String(150), nullable=False)

    isbn = Column(String(20), unique=True, nullable=False)

    total_copies = Column(Integer, nullable=False)

    available_copies = Column(Integer, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "total_copies >= 0",
            name="check_total_copies"
        ),
        CheckConstraint(
            "available_copies >= 0 AND available_copies <= total_copies",
            name="check_available_copies"
        ),
    )


class BookIssue(Base):
    __tablename__ = "book_issues"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    book_id = Column(
        Integer,
        ForeignKey("books.id"),
        nullable=False
    )

    issued_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    due_date = Column(DateTime(timezone=True), nullable=False)

    returned_at = Column(DateTime(timezone=True), nullable=True)

    status = Column(
        String(20),
        nullable=False,
        default="issued"
    )
