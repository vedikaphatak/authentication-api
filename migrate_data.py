
import sqlite3
from datetime import datetime

from sqlalchemy import inspect, text
from sqlalchemy.types import DateTime, Boolean

from database import engine, Base
import models

SOURCE_DB = "auth.db"

TABLE_ORDER = [
    "users",
    "books",
    "revoked_tokens",
    "password_reset_tokens",
    "book_issues",
]

print("Starting migration...")

source = sqlite3.connect(SOURCE_DB)
source.row_factory = sqlite3.Row

try:
    # Check source tables
    source_tables = {
        row[0]
        for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }

    for name in TABLE_ORDER:
        if name not in source_tables:
            raise Exception(f"Source table missing: {name}")

    # Prevent accidental duplicate migration
    inspector = inspect(engine)

    with engine.connect() as conn:
        for name in TABLE_ORDER:
            count = conn.execute(
                text(f'SELECT COUNT(*) FROM "{name}"')
            ).scalar()

            if count != 0:
                raise Exception(
                    f"PostgreSQL table {name} is not empty. "
                    "Migration stopped to prevent duplicates."
                )

    # Transfer all records in one transaction
    with engine.begin() as conn:

        for name in TABLE_ORDER:
            table = Base.metadata.tables[name]

            rows = source.execute(
                f'SELECT * FROM "{name}"'
            ).fetchall()

            records = []

            for row in rows:
                record = {}

                for column in table.columns:
                    if column.name not in row.keys():
                        continue

                    value = row[column.name]

                    if value is not None:
                        if isinstance(column.type, DateTime):
                            if isinstance(value, str):
                                value = datetime.fromisoformat(
                                    value.replace("Z", "+00:00")
                                )

                        elif isinstance(column.type, Boolean):
                            value = bool(value)

                    record[column.name] = value

                records.append(record)

            if records:
                conn.execute(table.insert(), records)

            print(f"{name}: {len(records)} records transferred")

        # Reset PostgreSQL auto-increment sequences
        for name in ["users", "books", "password_reset_tokens",
                     "book_issues"]:

            conn.execute(
                text("""
                    SELECT setval(
                        pg_get_serial_sequence(:table_name, 'id'),
                        COALESCE(
                            (SELECT MAX(id) FROM
                             information_schema.tables
                             WHERE table_name = :table_name),
                            1
                        ),
                        false
                    )
                """),
                {"table_name": name}
            ) if False else None

            max_id = conn.execute(
                text(f'SELECT MAX(id) FROM "{name}"')
            ).scalar()

            if max_id is not None:
                conn.execute(
                    text("""
                        SELECT setval(
                            pg_get_serial_sequence(:table_name, 'id'),
                            :max_id,
                            true
                        )
                    """),
                    {"table_name": name, "max_id": max_id}
                )

    print("\nMIGRATION SUCCESSFUL!")

except Exception:
    print("\nMIGRATION FAILED. Transaction rolled back.")
    raise

finally:
    source.close()
