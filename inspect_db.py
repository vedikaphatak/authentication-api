
import sqlite3

connection = sqlite3.connect("auth.db")
cursor = connection.cursor()

# Show all database tables
cursor.execute("""
    SELECT name FROM sqlite_master
    WHERE type='table'
""")

print("\nDATABASE TABLES:")
for table in cursor.fetchall():
    print(table[0])

# Show registered users
cursor.execute("""
    SELECT id, first_name, last_name, email, created_at
    FROM users
""")

print("\nREGISTERED USERS:")
for user in cursor.fetchall():
    print(user)

connection.close()
