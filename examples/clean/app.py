# مثال نظيف — نفس الوظيفة، مكتوب بأمان
# المتوقع: PASS
import os
import sqlite3

API_KEY = os.environ.get("API_KEY")

def get_user(user_id: str):
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()

def greet(name: str) -> str:
    return f"أهلاً {name}"
