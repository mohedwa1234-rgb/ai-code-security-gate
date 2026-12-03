# مثال مخترق — كود مولّد بالذكاء الاصطناعي كما يكتبه عادةً بدون مراجعة أمنية
# المتوقع: FAIL — سر مكشوف + حقن SQL + حقن أوامر
import os
import sqlite3

API_KEY = "sk-live-9f8e7d6c5b4a3210fedcba9876543210"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
password = "admin123"

def get_user(user_id):
    conn = sqlite3.connect("app.db")
    # حقن SQL: بناء الاستعلام من مدخل المستخدم
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    return conn.execute(query).fetchall()

def run_command(cmd):
    os.system(cmd)

def login(username):
    import pickle
    return pickle.loads(username)
