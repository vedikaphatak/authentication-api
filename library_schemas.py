
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime


class BookCreate(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    author: str = Field(min_length=2, max_length=150)
    isbn: str = Field(min_length=10, max_length=20)
    total_copies: int = Field(ge=1)


class BookResponse(BaseModel):
    id: int
    title: str
    author: str
    isbn: str
    total_copies: int
    available_copies: int

    model_config = ConfigDict(from_attributes=True)


class BookIssueResponse(BaseModel):
    id: int
    user_id: int
    book_id: int
    issued_at: datetime
    due_date: datetime
    returned_at: datetime | None
    status: str

    model_config = ConfigDict(from_attributes=True)
