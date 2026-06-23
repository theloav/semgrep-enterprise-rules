import sqlite3
from sqlalchemy import text
from flask import request

conn = sqlite3.connect(":memory:")
cursor = conn.cursor()

# ruleid: sqli-string-format-in-query
def get_user_bad(user_id):
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % user_id)

# ruleid: sqli-string-format-in-query
def get_user_fstring(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")

# ruleid: sqli-string-format-in-query
def search_bad(term):
    q = "SELECT * FROM products WHERE name LIKE '%%%s%%'" % term
    cursor.execute(q)

# ruleid: sqli-string-concat-in-query
def login_bad(username):
    cursor.execute("SELECT * FROM users WHERE username = '" + username + "'")

# ruleid: sqli-string-concat-in-query
def filter_bad(col, val):
    q = "SELECT * FROM t WHERE " + col + " = ?"
    cursor.execute(q)

# ruleid: sqli-sqlalchemy-text-unsafe
def sa_bad(user_id):
    return text(f"SELECT * FROM users WHERE id = {user_id}")

# ruleid: sqli-sqlalchemy-text-unsafe
def sa_concat(table, user_id):
    return text("SELECT * FROM " + table + " WHERE id = :id")

# ok: sqli-string-format-in-query
def get_user_safe(user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

# ok: sqli-string-format-in-query
def get_user_parameterised(user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

# ok: sqli-sqlalchemy-text-unsafe
def sa_safe(user_id):
    return text("SELECT * FROM users WHERE id = :id")
