
from database import engine, SessionLocal, Base
from models import User, Book
from auth import hash_password

Base.metadata.create_all(bind=engine)

db = SessionLocal()

try:
    dummy_users = [
        ("Rahul", "Sharma", "rahul@gmail.com"),
        ("Priya", "Patil", "priya@gmail.com"),
        ("Amit", "Kulkarni", "amit@gmail.com")
    ]

    for first, last, email in dummy_users:
        existing = db.query(User).filter(User.email == email).first()

        if not existing:
            db.add(User(
                first_name=first,
                last_name=last,
                email=email,
                password_hash=hash_password("Library@123")
            ))

    dummy_books = [
        ("Python Programming", "Mark Lutz", "9780596000855", 2),
        ("Clean Code", "Robert Martin", "9780132350884", 1),
        ("Atomic Habits", "James Clear", "9780735211292", 3),
        ("Deep Learning", "Ian Goodfellow", "9780262035613", 2),
        ("Rich Dad Poor Dad", "Robert Kiyosaki", "9781612680194", 1),
        ("The Alchemist", "Paulo Coelho", "9780062315007", 2)
    ]

    for title, author, isbn, copies in dummy_books:
        existing = db.query(Book).filter(Book.isbn == isbn).first()

        if not existing:
            db.add(Book(
                title=title,
                author=author,
                isbn=isbn,
                total_copies=copies,
                available_copies=copies
            ))

    db.commit()
    print("Dummy users and books inserted successfully!")

except Exception:
    db.rollback()
    raise

finally:
    db.close()
